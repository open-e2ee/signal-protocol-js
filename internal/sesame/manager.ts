/**
 * SESAME (Secure Encrypted Stored Authenticated Messaging Extension)
 *
 * Signal Protocol Section 7 - SESAME
 * Multi-device session management for encrypted asynchronous messaging.
 *
 * Key Features:
 * - Generic support for SESAME's per-user and per-device identity-key models.
 *   The client provisions one composite tuple per user and identity type
 * - Session convergence through receive-activated switching
 * - 3-phase message sending process
 * - Automatic session expiration and cleanup
 * - Retry request mechanism for failed decryption
 * - Stale record cleanup to prevent storage growth
 *
 * @see https://signal.org/docs/specifications/sesame/
 */

import { defaultSignalProtocolLogger, type Logger } from '../../logger';
import {
  type SesameManager,
  type SesameStorage,
  type UserID,
  type DeviceID,
  type SessionID,
  type UserRecord,
  type DeviceRecord,
  type SesameMessage,
  type RetryRequest,
  type RetryReason,
  type SesameConfig,
  type SesameStats,
  DEFAULT_SESAME_CONFIG,
  SesameError,
  SesameDeviceNotFoundError,
  type DeviceListResponse,
  type RetryResult,
  type RetryHandlingOptions,
  type SesameEvents,
  type OutgoingMessageBatch,
  type SesameSendOptions,
  type MessageRecordPlaintext,
} from './types';
import type { MessageRecordStore } from '../../local/store';
import { validateSesameConfig } from './validation';
import type { SessionState, SessionRecord } from '../../types/session';
import { SessionRecord as SessionRecordNS } from '../../types/session';
import { ProtocolAddress } from '../../types/address';
import type { Base64 } from '../../types/utils';
import {
  withDeviceListSyncLock,
  withDeviceRecordLocks,
  withUserRecordLock,
} from '../session/record-locks';
import { SessionResolver } from '../session/session-resolver';
import { writeAfterWipes } from '../session/wipe-epoch';
import type { Ciphertext } from '../../keys';
import type { ReceiveWorkSeed } from '../../types/api';
import {
  encodeCompositeIdentityV1,
  UNPINNED_DEVICE_IDENTITY_KEY,
} from '../../keys/identity';
import {
  addDeviceLocked,
  computeSesameStats,
  relistDeviceLocked,
  removeDeviceLocked,
  syncDeviceListLocked,
  type SesameDeviceSyncContext,
} from './device-sync';
import { receiveSesameMessage, type SesameReceiveContext } from './receive-pipeline';
import {
  createSesameRetryRequest,
  handleSesameRetryRequest,
  type SesameRetryContext,
} from './retry-requests';
import {
  MAX_SEND_RETRIES,
  sendMessageWithRecord,
  sendSesameBatch,
  sendToLocalOtherDevices,
  type SesameSendContext,
} from './send-pipeline';

export { MAX_SEND_RETRIES };

/**
 * Protocol manager interface for encryption/decryption
 * Uses ProtocolAddress for type-safe session identification
 */
export interface ProtocolManager {
  encrypt(
    remoteAddress: ProtocolAddress,
    plaintext: string,
    metadataOut?: { ratchetKey?: string }
  ): Promise<Ciphertext>;
  decrypt(
    remoteAddress: ProtocolAddress,
    ciphertext: Ciphertext,
    receiveWork?: ReceiveWorkSeed
  ): Promise<string>;
  /**
   * Get the session record for a remote address.
   * Used by SESAME to sync sessions after PreKeyMessage decryption.
   * @param remoteAddress - The remote protocol address
   * @returns The session record, or null if no session exists
   */
  getSession(remoteAddress: ProtocolAddress): Promise<SessionRecord | null>;
}

/**
 * SESAME Manager implementation
 *
 * Manages multi-device sessions following the Signal Protocol SESAME specification.
 *
 * Supports event callbacks for observability via the SesameEvents interface.
 *
 * Every write of a user record or a device record reads the record, changes
 * it, and writes it back. A per-user lock orders these writes, so two
 * concurrent writes for one user keep both changes. A write that carries a
 * session also takes the session lock of the device first, so it reads the
 * session that the protocol committed last. A write that does not change the
 * session writes a null session, which keeps the stored one. The locks order
 * the writes of one client process only. They do not order two browser tabs,
 * two workers, or two processes that share one store. The session lock comes
 * before the user lock, so the manager never holds the user lock across a
 * protocol call.
 */
export class DefaultSesameManager implements SesameManager {
  private storage: SesameStorage;
  private config: SesameConfig;
  private localUserId: UserID | null = null;
  private localDeviceId: DeviceID | null = null;
  private protocol: ProtocolManager | null = null;
  private readonly logger: Required<Logger>;

  /**
   * Optional MessageRecord store for SESAME retry request support.
   * When set, sent messages are stored so they can be resent on retry request.
   * Per SESAME Specification Section 6.2.
   */
  private messageRecordStore: MessageRecordStore | null = null;
  private messageRecordPlaintext: MessageRecordPlaintext = (plaintext) => plaintext;

  /**
   * O(1) session lookup index: sessionId -> { userId, deviceId }
   *
   * Maps sessionId (from ProtocolAddress.toString() of the session's remoteAddress)
   * to the userId and deviceId of the DeviceRecord containing that session.
   * Maintained during registerSession(), setSession(), removeDevice(),
   * and related methods to avoid O(n*m) scans in findSession().
   */
  private sessionIndex = new Map<string, { userId: string; deviceId: number }>();

  /**
   * Event callbacks for session lifecycle events.
   * Set via setEvents() or constructor options.
   */
  private events: SesameEvents = {};

  constructor(
    storage: SesameStorage,
    config?: Partial<SesameConfig>,
    protocol?: ProtocolManager,
    events?: SesameEvents,
    logger: Required<Logger> = defaultSignalProtocolLogger
  ) {
    this.logger = logger;
    // Validate configuration per SESAME specification
    const validation = validateSesameConfig(config);
    if (!validation.valid) {
      const errorMsg = `Invalid SESAME configuration: ${validation.errors.join('; ')}`;
      this.logger.error(errorMsg, {
        category: 'SESAME',
        data: { errors: validation.errors },
      });
      throw new SesameError(errorMsg, 'INVALID_CONFIG');
    }

    // Log warnings but allow configuration
    if (validation.warnings.length > 0) {
      this.logger.warn('SESAME configuration warnings', {
        category: 'SESAME',
        data: { warnings: validation.warnings },
      });
    }

    this.storage = storage;
    this.config = { ...DEFAULT_SESAME_CONFIG, ...config };
    this.protocol = protocol || null;
    this.events = events || {};
  }

  /**
   * Set the Signal Protocol manager for encryption/decryption
   * This must be called before using send/receive
   */
  setProtocolManager(protocol: ProtocolManager): void {
    this.protocol = protocol;
  }

  /**
   * Set the MessageRecord store for retry request support.
   * Per SESAME Specification Section 6.2 - "Each MessageRecord stores
   * the plaintext of the encrypted message."
   *
   * When set, sent messages are stored so they can be resent on retry request.
   */
  setMessageRecordStore(
    store: MessageRecordStore,
    recordPlaintext: MessageRecordPlaintext = (plaintext) => plaintext
  ): void {
    this.messageRecordStore = store;
    this.messageRecordPlaintext = recordPlaintext;
  }

  /**
   * Set event callbacks for session lifecycle events.
   *
   * @param events - Event callbacks to set
   */
  setEvents(events: SesameEvents): void {
    this.events = events;
  }

  /**
   * Get current event callbacks
   */
  getEvents(): SesameEvents {
    return this.events;
  }

  private deviceSyncContext(): SesameDeviceSyncContext {
    return {
      storage: this.storage,
      config: this.config,
      events: this.events,
      logger: this.logger,
      withUserLock: (userId, op) => this.withUserLock(userId, op),
      withDeviceLocks: (userId, deviceId, op) => this.withDeviceLocks(userId, deviceId, op),
      getDeviceRecord: (userId, deviceId) => this.getDeviceRecord(userId, deviceId),
      archiveCurrentIndexed: (userId, deviceId, session) =>
        this.archiveCurrentIndexed(userId, deviceId, session),
    };
  }

  private sendContext(): SesameSendContext {
    return {
      storage: this.storage,
      localUserId: this.localUserId,
      localDeviceId: this.localDeviceId,
      protocol: this.protocol,
      messageRecordStore: this.messageRecordStore,
      messageRecordPlaintext: this.messageRecordPlaintext,
      logger: this.logger,
      withUserLock: (userId, op) => this.withUserLock(userId, op),
      getDeviceRecord: (userId, deviceId) => this.getDeviceRecord(userId, deviceId),
      getUserRecord: (userId) => this.getUserRecord(userId),
      canSendOnRecord: (session) => this.canSendOnRecord(session),
      syncDeviceList: (response) => this.syncDeviceList(response),
    };
  }

  private receiveContext(): SesameReceiveContext {
    return {
      storage: this.storage,
      localUserId: this.localUserId,
      localDeviceId: this.localDeviceId,
      protocol: this.protocol,
      events: this.events,
      logger: this.logger,
      withDeviceLocks: (userId, deviceId, op) => this.withDeviceLocks(userId, deviceId, op),
      getDeviceRecord: (userId, deviceId) => this.getDeviceRecord(userId, deviceId),
      getSession: (userId, deviceId) => this.getSession(userId, deviceId),
      removeDeviceFromSessionIndex: (userId, deviceId) =>
        this.removeDeviceFromSessionIndex(userId, deviceId),
      indexSessionRecord: (userId, deviceId, sessionRecord) =>
        this.indexSessionRecord(userId, deviceId, sessionRecord),
    };
  }

  private retryContext(): SesameRetryContext {
    return {
      config: this.config,
      localUserId: this.localUserId,
      localDeviceId: this.localDeviceId,
      messageRecordStore: this.messageRecordStore,
      logger: this.logger,
      getActiveSession: (userId, deviceId) => this.getActiveSession(userId, deviceId),
      archiveSessionForDevice: (userId, deviceId) => this.archiveSessionForDevice(userId, deviceId),
    };
  }

  /**
   * Run a read-modify-write of one user's records under the per-user lock.
   * The lock is not reentrant, and the session lock comes first, so the
   * operation must not take the user lock again or call the protocol. It
   * must not write a session. The operation starts after each wipe of the
   * store in progress ends, so it does not write back what a wipe deleted.
   */
  private withUserLock<T>(userId: UserID, operation: () => Promise<T>): Promise<T> {
    return withUserRecordLock(this.storage, userId, () => writeAfterWipes(this.storage, operation));
  }

  /**
   * Run a read-modify-write of one device record and its session under the
   * session lock of the device and then the per-user lock. The operation must
   * not take either lock again or call a protocol encrypt or decrypt. The
   * operation starts after each wipe of the store in progress ends, so it
   * does not write back what a wipe deleted.
   */
  private withDeviceLocks<T>(
    userId: UserID,
    deviceId: DeviceID,
    operation: () => Promise<T>
  ): Promise<T> {
    return withDeviceRecordLocks(this.storage, userId, deviceId, () =>
      writeAfterWipes(this.storage, operation)
    );
  }

  /**
   * Initialize SESAME manager with local device information
   */
  async initialize(localUserId: UserID, localDeviceId: DeviceID): Promise<void> {
    this.localUserId = localUserId;
    this.localDeviceId = localDeviceId;

    this.logger.debug('SESAME: Initialized', {
      category: 'E2EE',
      data: {
        operation: 'sesame-init',
        userId: localUserId,
        deviceId: localDeviceId,
      },
    });
  }

  /**
   * Add a device for a user with its identity key
   *
   * @throws {SesameError} if deviceId is outside valid range (1-5)
   */
  async addDevice(
    userId: UserID,
    deviceId: DeviceID,
    identityKey: Uint8Array,
    _prekeyBundle?: unknown
  ): Promise<void> {
    await this.withUserLock(userId, () =>
      addDeviceLocked(this.deviceSyncContext(), userId, deviceId, identityKey)
    );
  }

  /**
   * Remove a device from a user. The removal archives the current session of
   * the device, marks the record removed, and keeps the record, so a message
   * that the device sent earlier still decrypts.
   */
  async removeDevice(userId: UserID, deviceId: DeviceID): Promise<void> {
    await this.withDeviceLocks(userId, deviceId, () =>
      removeDeviceLocked(this.deviceSyncContext(), userId, deviceId)
    );
  }

  /**
   * Return a removed device to the fan-out set after its device list names
   * it again.
   */
  async relistDevice(userId: UserID, deviceId: DeviceID): Promise<void> {
    await this.withUserLock(userId, async () => {
      const deviceRecord = await this.storage.getDeviceRecord(userId, deviceId);
      if (deviceRecord) await relistDeviceLocked(this.deviceSyncContext(), deviceRecord);
    });
  }

  /**
   * Clear pending verification flag for a device after user verifies safety numbers.
   * This unblocks messaging to the device.
   */
  async clearPendingVerification(userId: UserID, deviceId: DeviceID): Promise<void> {
    await this.withUserLock(userId, async () => {
      const record = await this.storage.getDeviceRecord(userId, deviceId);
      if (record && record.pendingVerification) {
        record.pendingVerification = false;
        await this.storage.setDeviceRecord(userId, deviceId, { ...record, session: null });
        this.logger.info('SESAME: Cleared pending verification', {
          category: 'E2EE',
          data: {
            operation: 'sesame-clear-verification',
            userId,
            deviceId,
          },
        });
      }
    });
  }

  /**
   * Get device record for a specific user and device
   */
  async getDeviceRecord(userId: UserID, deviceId: DeviceID): Promise<DeviceRecord | null> {
    return await this.storage.getDeviceRecord(userId, deviceId);
  }

  /**
   * Get user record with all devices
   */
  async getUserRecord(userId: UserID): Promise<UserRecord | null> {
    return await this.storage.getUserRecord(userId);
  }

  /**
   * Get the full session record for a device.
   * Returns the SessionRecord which includes currentSession and archivedSessions.
   */
  async getSession(userId: UserID, deviceId: DeviceID): Promise<SessionRecord | null> {
    const deviceRecord = await this.storage.getDeviceRecord(userId, deviceId);
    return deviceRecord?.session ?? null;
  }

  /**
   * Get the active session state for a device.
   * Returns SessionRecord.currentSession.
   */
  async getActiveSession(userId: UserID, deviceId: DeviceID): Promise<SessionState | null> {
    const sessionRecord = await this.getSession(userId, deviceId);
    return sessionRecord?.currentSession ?? null;
  }

  /**
   * Get the registration ID of the remote device in the current session.
   * Returns undefined if no current session exists.
   */
  async getRemoteRegistrationId(userId: UserID, deviceId: DeviceID): Promise<number | undefined> {
    const session = await this.getActiveSession(userId, deviceId);
    return session?.remoteRegistrationId;
  }

  /**
   * Set the session record for a device (internal helper).
   * Uses SessionRecord.archiveCurrent() to move the previous active session to archived.
   */
  async setSession(
    userId: UserID,
    deviceId: DeviceID,
    sessionRecord: SessionRecord
  ): Promise<void> {
    await this.withDeviceLocks(userId, deviceId, () =>
      this.setSessionLocked(userId, deviceId, sessionRecord)
    );
  }

  private async setSessionLocked(
    userId: UserID,
    deviceId: DeviceID,
    sessionRecord: SessionRecord
  ): Promise<void> {
    const deviceRecord = await this.storage.getDeviceRecord(userId, deviceId);
    if (!deviceRecord) {
      throw new SesameDeviceNotFoundError(`Device not found: ${userId}/${deviceId}`);
    }

    // Clear old index entries and add new ones
    this.removeDeviceFromSessionIndex(userId, deviceId);
    this.indexSessionRecord(userId, deviceId, sessionRecord);

    // Update device record with new session
    deviceRecord.session = sessionRecord;
    deviceRecord.updatedAt = Date.now();
    await this.storage.setDeviceRecord(userId, deviceId, deviceRecord);

    const sessionId = sessionRecord.currentSession?.remoteAddress
      ? ProtocolAddress.toString(sessionRecord.currentSession.remoteAddress)
      : 'none';

    this.logger.debug('SESAME: Session updated', {
      category: 'E2EE',
      data: {
        operation: 'sesame-set-session',
        userId,
        deviceId,
        sessionId,
        archivedCount: Object.keys(sessionRecord.archivedSessions).length,
      },
    });
  }

  /**
   * Register a newly established Double Ratchet session with SESAME.
   */
  async registerSession(
    userId: UserID,
    deviceId: DeviceID,
    sessionState: SessionState,
    isInitiator: boolean
  ): Promise<void> {
    await this.withDeviceLocks(userId, deviceId, async () => {
      const deviceRecord = await this.storage.getDeviceRecord(userId, deviceId);
      await this.registerSessionLocked(userId, deviceId, deviceRecord, sessionState, isInitiator);
    });
    this.reportSessionRegistered(userId, deviceId, isInitiator);
  }

  /**
   * Register the session that a session start of this device stored, as the
   * initiator.
   */
  async registerStartedSession(
    userId: UserID,
    deviceId: DeviceID,
    baseKey: Base64
  ): Promise<boolean> {
    const registered = await this.withDeviceLocks(userId, deviceId, async () => {
      const deviceRecord = await this.storage.getDeviceRecord(userId, deviceId);
      const current = deviceRecord?.session?.currentSession;
      if (!current || current.baseKey !== baseKey) return false;
      await this.registerSessionLocked(userId, deviceId, deviceRecord, current, true);
      return true;
    });
    if (registered) this.reportSessionRegistered(userId, deviceId, true);
    return registered;
  }

  /**
   * The write of `registerSession`. The caller holds the device locks and
   * read `deviceRecord` under them.
   */
  private async registerSessionLocked(
    userId: UserID,
    deviceId: DeviceID,
    deviceRecord: DeviceRecord | null,
    sessionState: SessionState,
    isInitiator: boolean
  ): Promise<void> {
    if (!deviceRecord) {
      // Auto-create device record if it does not exist. Pin the peer identity the
      // session was actually negotiated against. A placeholder here would later
      // compare unequal to that same identity and forge an identity-change event.
      await addDeviceLocked(
        this.deviceSyncContext(),
        userId,
        deviceId,
        sessionState.remoteIdentity
          ? encodeCompositeIdentityV1(sessionState.remoteIdentity)
          : UNPINNED_DEVICE_IDENTITY_KEY
      );
      deviceRecord = await this.storage.getDeviceRecord(userId, deviceId);
    }

    // The caller read the session state before this lock. A send or a receive
    // can have committed a newer state of the same session since then, so
    // register the state of that session that the store holds now.
    const storedState = deviceRecord?.session
      ? SessionRecordNS.findSession(deviceRecord.session, sessionState.baseKey)
      : null;

    // Create or update session record using SessionResolver
    const sessionRecord = SessionResolver.insertSession(
      deviceRecord?.session ?? null,
      storedState ?? sessionState,
      isInitiator,
      this.config.maxInactiveSessions
    );

    // Set the session record
    await this.setSessionLocked(userId, deviceId, sessionRecord);
  }

  /** Log a registered session and emit the session established event. */
  private reportSessionRegistered(userId: UserID, deviceId: DeviceID, isInitiator: boolean): void {
    const address = ProtocolAddress.create(userId, deviceId);
    this.logger.debug('SESAME: Session registered', {
      category: 'E2EE',
      data: {
        operation: 'sesame-register-session',
        userId,
        deviceId,
        sessionId: ProtocolAddress.toString(address),
        isInitiator,
      },
    });
    this.events.onSessionEstablished?.(address);
  }

  /**
   * Send a message to a specific device.
   */
  async sendMessage(
    recipientUserId: UserID,
    recipientDeviceId: DeviceID,
    plaintext: Uint8Array,
    options?: SesameSendOptions
  ): Promise<SesameMessage> {
    return sendMessageWithRecord(
      this.sendContext(),
      recipientUserId,
      recipientDeviceId,
      plaintext,
      options
    );
  }

  /**
   * Send an encrypted message to all devices of a user.
   */
  async send(
    recipientUserId: UserID,
    plaintext: Uint8Array,
    options?: SesameSendOptions
  ): Promise<OutgoingMessageBatch> {
    return sendSesameBatch(this.sendContext(), recipientUserId, plaintext, options);
  }

  async sendToLocalOtherDevices(
    plaintext: Uint8Array,
    options: SesameSendOptions & { listedDeviceIds: readonly DeviceID[] }
  ): Promise<SesameMessage[]> {
    return sendToLocalOtherDevices(this.sendContext(), plaintext, options);
  }

  /**
   * Receive and decrypt a message with receive-activated session convergence.
   */
  async receive(message: SesameMessage, receiveWork?: ReceiveWorkSeed): Promise<Uint8Array> {
    return receiveSesameMessage(this.receiveContext(), message, receiveWork);
  }

  /**
   * Create a retry request for a failed message.
   */
  async createRetryRequest(
    failedMessage: SesameMessage,
    reason: RetryReason,
    options?: { senderKey?: boolean }
  ): Promise<RetryRequest> {
    return createSesameRetryRequest(this.retryContext(), failedMessage, reason, options);
  }

  /**
   * Handle an incoming retry request.
   */
  async handleRetryRequest(
    retryRequest: RetryRequest,
    options?: RetryHandlingOptions
  ): Promise<RetryResult> {
    return handleSesameRetryRequest(this.retryContext(), retryRequest, options);
  }

  /**
   * Archive the session of one device in the protocol store and in its
   * device record, so the next send to the device starts a new session.
   */
  async archiveSession(
    userId: UserID,
    deviceId: DeviceID,
    archiveProtocolSession: () => Promise<void>
  ): Promise<void> {
    await this.withDeviceLocks(userId, deviceId, async () => {
      await archiveProtocolSession();
      await this.archiveSessionForDeviceLocked(userId, deviceId);
    });
  }

  private async archiveSessionForDevice(userId: UserID, deviceId: DeviceID): Promise<void> {
    await this.withDeviceLocks(userId, deviceId, () =>
      this.archiveSessionForDeviceLocked(userId, deviceId)
    );
  }

  private archiveCurrentIndexed(
    userId: UserID,
    deviceId: DeviceID,
    session: SessionRecord | null
  ): SessionRecord | null {
    if (!session?.currentSession) return session;
    const archived = SessionResolver.archiveCurrentSession(
      session,
      this.config.maxInactiveSessions
    );
    // The session moved from current to archived.
    this.removeDeviceFromSessionIndex(userId, deviceId);
    this.indexSessionRecord(userId, deviceId, archived);
    return archived;
  }

  private async archiveSessionForDeviceLocked(userId: UserID, deviceId: DeviceID): Promise<void> {
    const deviceRecord = await this.storage.getDeviceRecord(userId, deviceId);
    if (!deviceRecord?.session?.currentSession) {
      // No active session to archive
      return;
    }

    const sessionId = ProtocolAddress.toString(deviceRecord.session.currentSession.remoteAddress);
    deviceRecord.session = this.archiveCurrentIndexed(userId, deviceId, deviceRecord.session);

    // An archive follows a sign that the device lost its session, so it can
    // also have lost the own sender keys. The same write deletes the handoff
    // rows of the device in every group.
    await this.storage.setDeviceRecord(userId, deviceId, deviceRecord, {
      senderKeyHandoffInvalidation: { userId, deviceId },
    });

    this.logger.debug('SESAME: Session archived', {
      category: 'E2EE',
      data: {
        operation: 'sesame-archive-session',
        userId,
        deviceId,
        sessionId,
      },
    });
  }

  private getSessionCreatedAt(session: SessionRecord): number {
    return session.currentSession?.createdAt ?? session.metadata?.createdAt ?? 0;
  }

  private canSendOnRecord(session: SessionRecord | null | undefined): boolean {
    if (!session?.currentSession) return false;
    if (session.currentSession.hasReceivedMessage === false) {
      return Date.now() - this.getSessionCreatedAt(session) <= this.config.maxUnacknowledgedSessionAge;
    }
    return true;
  }

  async canSendOnSession(sessionId: SessionID): Promise<boolean> {
    return this.canSendOnRecord(await this.findSession(sessionId));
  }

  private indexSessionRecord(
    userId: string,
    deviceId: number,
    sessionRecord: SessionRecord | null
  ): void {
    if (!sessionRecord) return;

    const entry = { userId, deviceId };

    if (sessionRecord.currentSession?.remoteAddress) {
      const sid = ProtocolAddress.toString(sessionRecord.currentSession.remoteAddress);
      this.sessionIndex.set(sid, entry);
    }

    for (const archivedSession of Object.values(sessionRecord.archivedSessions)) {
      if (!archivedSession?.remoteAddress) continue;
      const sid = ProtocolAddress.toString(archivedSession.remoteAddress);
      this.sessionIndex.set(sid, entry);
    }
  }

  private removeDeviceFromSessionIndex(userId: string, deviceId: number): void {
    for (const [sid, entry] of this.sessionIndex) {
      if (entry.userId === userId && entry.deviceId === deviceId) {
        this.sessionIndex.delete(sid);
      }
    }
  }

  private async findSession(sessionId: SessionID): Promise<SessionRecord | null> {
    const entry = this.sessionIndex.get(sessionId);

    if (entry) {
      const deviceRecord = await this.storage.getDeviceRecord(entry.userId, entry.deviceId);
      if (!deviceRecord?.session) {
        // Index is stale - clean it up
        this.sessionIndex.delete(sessionId);
        return null;
      }
      return deviceRecord.session;
    }

    // Index miss. Parse sessionId and look up directly from storage.
    let parsed: ProtocolAddress;
    try {
      parsed = ProtocolAddress.parse(sessionId);
    } catch {
      return null;
    }

    const deviceRecord = await this.storage.getDeviceRecord(parsed.userId, parsed.deviceId);
    if (!deviceRecord?.session) {
      return null;
    }

    // Rebuild the index entry so subsequent lookups are O(1)
    this.indexSessionRecord(parsed.userId, parsed.deviceId, deviceRecord.session);

    return deviceRecord.session;
  }

  /**
   * Clean up expired sessions based on maxRecv threshold
   */
  async cleanupExpiredSessions(): Promise<number> {
    const count = await this.storage.cleanupExpiredSessions(this.config.maxRecv);

    this.logger.debug('SESAME: Cleaned up expired sessions', {
      category: 'E2EE',
      data: {
        operation: 'sesame-cleanup',
        expiredCount: count,
      },
    });

    return count;
  }

  /**
   * Delete the stale device records: a record with no session that is older
   * than maxLatency, and a removed record whose removal is older than
   * maxLatency. The client runs it at start, after the receive queue resume.
   */
  async cleanupStaleRecords(): Promise<number> {
    if (!this.config.enableStaleRecordCleanup) {
      return 0;
    }

    const count = await this.storage.deleteStaleRecords(this.config.maxLatency);

    this.logger.debug('SESAME: Cleaned up stale records', {
      category: 'E2EE',
      data: {
        operation: 'sesame-cleanup',
        staleCount: count,
      },
    });

    return count;
  }

  /**
   * Synchronize device list from server response.
   */
  async syncDeviceList(deviceListResponse: DeviceListResponse): Promise<void> {
    await withDeviceListSyncLock(this.storage, deviceListResponse.userId, () =>
      syncDeviceListLocked(this.deviceSyncContext(), deviceListResponse)
    );
  }

  /**
   * Get statistics about SESAME state.
   */
  async getStats(): Promise<SesameStats> {
    return computeSesameStats(this.storage, this.config);
  }
}
