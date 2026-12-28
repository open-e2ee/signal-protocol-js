/**
 * SESAME receive pipeline: session convergence, PreKeyMessage establishment,
 * and transactional device/session persistence after decryption.
 */

import { utf8Decode } from '../platform';
import type { Logger } from '../../logger';
import type { SessionRecord } from '../../types/session';
import { ProtocolAddress } from '../../types/address';
import { base64ToBytes } from '../crypto/utils';
import type { Base64 } from '../../types/utils';
import {
  parsePreKeySignalProtocolMessageEnvelope,
  decodePreKeySignalProtocolMessage,
} from '../encoding/proto';
import { SessionResolver } from '../session/session-resolver';
import { isSessionLockContention } from '../session/session-trust';
import { SessionWipedError, wipeEpoch } from '../session/wipe-epoch';
import type { Ciphertext } from '../../keys';
import {
  DuplicatedMessageError,
  EncryptionError,
  EncryptionErrorCode,
  UntrustedIdentityError,
} from '../../types/errors';
import type { ReceiveWorkSeed } from '../../types/api';
import {
  compareDeviceIdentityKeys,
  decodeCompositeIdentityV1,
  encodeCompositeIdentityV1,
} from '../../keys/identity';
import {
  type SesameStorage,
  type UserID,
  type DeviceID,
  type DeviceRecord,
  type SesameMessage,
  SesameError,
  DecryptionFailedError,
  isRemovedDevice,
  updateSessionRecordAfterReceive,
  type SesameEvents,
} from './types';
import { reportRelisted } from './device-sync';

/**
 * Minimal protocol decryption view required by the receive pipeline.
 */
export interface SesameReceiveProtocol {
  decrypt(
    remoteAddress: ProtocolAddress,
    ciphertext: Ciphertext,
    receiveWork?: ReceiveWorkSeed
  ): Promise<string>;
  getSession(remoteAddress: ProtocolAddress): Promise<SessionRecord | null>;
}

export interface SesameReceiveContext {
  readonly storage: SesameStorage;
  readonly localUserId: UserID | null;
  readonly localDeviceId: DeviceID | null;
  readonly protocol: SesameReceiveProtocol | null;
  readonly events: SesameEvents;
  readonly logger: Required<Logger>;
  withDeviceLocks<T>(userId: UserID, deviceId: DeviceID, operation: () => Promise<T>): Promise<T>;
  getDeviceRecord(userId: UserID, deviceId: DeviceID): Promise<DeviceRecord | null>;
  getSession(userId: UserID, deviceId: DeviceID): Promise<SessionRecord | null>;
  removeDeviceFromSessionIndex(userId: string, deviceId: number): void;
  indexSessionRecord(userId: string, deviceId: number, sessionRecord: SessionRecord | null): void;
}

/**
 * Result of PreKeyMessage handling with pending records.
 *
 * TRANSACTIONAL DESIGN: Records are NOT persisted by handlePreKeyMessage.
 * Caller must persist after confirming decryption succeeded.
 * This prevents session state corruption if decryption fails.
 */
interface PreKeyMessageResult {
  /** Decrypted plaintext */
  plaintext: Uint8Array;
  /** The sender's DeviceRecord before decrypt, or null for a new sender */
  previousDeviceRecord: DeviceRecord | null;
  /** The canonical composite identity key that the PreKeyMessage carried */
  incomingIdentityKey: Uint8Array;
  /** The wipe epoch of the store before the read of `previousDeviceRecord` */
  wipeEpoch: number;
}

/**
 * Whether a decrypt started a new session: the current session after the
 * decrypt is not a session that the record held before it. A decrypt on a
 * held session, current or archived, starts none.
 */
function startedNewSession(before: SessionRecord | null, after: SessionRecord | null): boolean {
  const baseKey = after?.currentSession?.baseKey;
  if (!baseKey) return false;
  return (
    before?.currentSession?.baseKey !== baseKey && !(baseKey in (before?.archivedSessions ?? {}))
  );
}

/**
 * Deserialize Uint8Array back to Ciphertext string.
 */
function deserializeCiphertext(bytes: Uint8Array): Ciphertext {
  const text = utf8Decode(bytes);
  return text as Ciphertext;
}

/**
 * Handle PreKeyMessage decryption when no existing sessions match.
 */
async function handlePreKeyMessage(
  ctx: SesameReceiveContext,
  message: SesameMessage,
  senderAddress: ProtocolAddress,
  ciphertext: Ciphertext,
  receiveWork?: ReceiveWorkSeed
): Promise<PreKeyMessageResult> {
  ctx.logger.debug('SESAME: No existing sessions, trying PreKeyMessage handling', {
    category: 'E2EE',
    data: {
      operation: 'sesame-receive',
      senderUserId: message.senderUserId,
      senderDeviceId: message.senderDeviceId,
    },
  });

  // Snapshot SESAME state before protocol.decrypt() establishes a responder
  // session. The persist step reads it only to tell a new sender, a new
  // session, and a first-contact pin. The session data that it writes comes
  // from the store under the session lock, not from this snapshot.
  const epoch = wipeEpoch(ctx.storage);
  const previousDeviceRecord = await ctx.getDeviceRecord(
    message.senderUserId,
    message.senderDeviceId
  );

  // Note: ctx.protocol is guaranteed non-null because receiveSesameMessage() checks it first.
  const plaintextString = await ctx.protocol!.decrypt(senderAddress, ciphertext, receiveWork);
  const decryptedPlaintext = new TextEncoder().encode(plaintextString);

  // Parse PreKeyMessage to get sender's identity key (binary protobuf format)
  // This is needed for both new senders AND existing senders (to detect identity key changes)
  let incomingIdentityKey: Uint8Array;
  try {
    const bytes = base64ToBytes(ciphertext as Base64);
    if (bytes.length < 2) throw new Error('Too short');

    // Parse PreKeySignalProtocolMessage to get identity key
    const { protobufBytes } = parsePreKeySignalProtocolMessageEnvelope(bytes);
    const preKeyFields = decodePreKeySignalProtocolMessage(protobufBytes);

    if (!preKeyFields.identityKey?.length) {
      throw new DecryptionFailedError(message.sessionId, 0);
    }

    // The independent profile carries exactly one canonical 67-byte composite
    // tuple. Decode and re-encode so unknown tags/profile bytes fail before
    // any SESAME user or device record is prepared.
    incomingIdentityKey = encodeCompositeIdentityV1(
      decodeCompositeIdentityV1(preKeyFields.identityKey)
    );
  } catch (e) {
    if (e instanceof DecryptionFailedError) throw e;
    throw new DecryptionFailedError(message.sessionId, 0);
  }

  // TRANSACTIONAL: DO NOT persist here - caller will persist after successful decrypt
  // This prevents session state corruption if subsequent processing fails
  ctx.logger.debug('SESAME: Session prepared from PreKeyMessage (pending persist)', {
    category: 'E2EE',
    data: {
      operation: 'sesame-receive',
      senderUserId: message.senderUserId,
      senderDeviceId: message.senderDeviceId,
    },
  });

  return {
    plaintext: decryptedPlaintext,
    previousDeviceRecord,
    incomingIdentityKey,
    wipeEpoch: epoch,
  };
}

/**
 * Persist the DeviceRecord for a decrypted PreKeyMessage.
 */
async function persistPreKeyResult(
  ctx: SesameReceiveContext,
  senderAddress: ProtocolAddress,
  result: PreKeyMessageResult
): Promise<void> {
  const { userId, deviceId } = senderAddress;
  const incomingIdentityKey = result.incomingIdentityKey;
  const newSender = result.previousDeviceRecord === null;

  const comparison = await ctx.withDeviceLocks(userId, deviceId, async () => {
    // A wipe of the store after the first read deleted what the receive
    // read, so nothing is written. The operation starts after the wipe ends.
    if (wipeEpoch(ctx.storage) !== result.wipeEpoch) return null;
    const sessionFromProtocol = await ctx.protocol!.getSession(senderAddress);
    // The decrypt archived the session that the store held under this
    // lock, so the record that the store holds now is the only source of
    // the session and its archive.
    const session = sessionFromProtocol
      ? updateSessionRecordAfterReceive(sessionFromProtocol)
      : null;

    const now = Date.now();
    const userRecord = newSender
      ? ((await ctx.storage.getUserRecord(userId)) ?? {
          userId,
          devices: new Map(),
          createdAt: now,
          updatedAt: now,
        })
      : null;
    const current = userRecord
      ? (userRecord.devices.get(deviceId) ?? null)
      : await ctx.storage.getDeviceRecord(userId, deviceId);

    // Both sides are canonical composite tuples, so a difference is a real
    // identity change and not an encoding artifact. A record that carries
    // no pinned identity yet is first contact, because session bookkeeping
    // created it before any identity was observed. TOFU-pin it silently
    // rather than reporting a change.
    const identityComparison = current
      ? compareDeviceIdentityKeys(current.identityKey, incomingIdentityKey)
      : null;
    // A new session from a removed device relists it, as a device list that
    // names it again does. The identity decision below still applies.
    let kept = current;
    if (
      current &&
      isRemovedDevice(current) &&
      startedNewSession(result.previousDeviceRecord?.session ?? null, session)
    ) {
      const { removedAt: _removedAt, ...listed } = current;
      kept = listed;
    }
    const deviceRecord: DeviceRecord = kept
      ? {
          ...kept,
          identityKey: identityComparison === 'same' ? kept.identityKey : incomingIdentityKey,
          session,
          updatedAt: now,
          ...(identityComparison === 'changed' ? { pendingVerification: true } : {}),
        }
      : {
          userId,
          deviceId,
          identityKey: incomingIdentityKey,
          session,
          createdAt: now,
          updatedAt: now,
        };

    if (userRecord) {
      userRecord.devices.set(deviceId, deviceRecord);
      userRecord.updatedAt = now;
      await ctx.storage.setUserRecord(userId, userRecord);
    }

    // Update session index for the newly established session
    ctx.removeDeviceFromSessionIndex(userId, deviceId);
    ctx.indexSessionRecord(userId, deviceId, deviceRecord.session);
    // The PreKey session can come from a new install of the device, which
    // holds no own sender key. The same write deletes the handoff rows of
    // the device in every group.
    await ctx.storage.setDeviceRecord(userId, deviceId, deviceRecord, {
      senderKeyHandoffInvalidation: { userId, deviceId },
    });
    if (kept !== current) reportRelisted(ctx.logger, ctx.events, userId, deviceId);

    // A store joins a device that has no pin with the identity of its
    // session, and the decrypt committed that session. A device that had no
    // pin before the decrypt is a first-contact pin.
    return identityComparison === 'same' && result.previousDeviceRecord?.identityKey.length === 0
      ? 'unpinned'
      : identityComparison;
  });

  if (comparison === 'unpinned') {
    ctx.logger.debug('SESAME: Pinned identity key on first contact (TOFU)', {
      category: 'E2EE',
      data: { userId, deviceId },
    });
  }

  if (comparison === 'changed') {
    // CRITICAL: Identity key changed - this is either a device reinstall
    // or a potential security issue (man-in-the-middle attack)
    ctx.logger.warn('SESAME: Identity key changed detected in PreKeyMessage', {
      category: 'SECURITY',
      data: { userId, deviceId, event: 'identity_key_changed' },
    });

    // Emit identity key changed event (safety number changed)
    ctx.events.onIdentityKeyChanged?.(userId, incomingIdentityKey);

    // Also emit security event
    ctx.events.onSecurityEvent?.(senderAddress, 'identity_key_changed');

    ctx.logger.info('SESAME: Session archived and identity key updated after device reinstall', {
      category: 'E2EE',
      data: { userId, deviceId },
    });
  }
}

/**
 * Update session metadata after receiving a message and persist to storage.
 */
async function persistSessionAfterReceive(
  ctx: SesameReceiveContext,
  senderAddress: ProtocolAddress,
  previous: SessionRecord
): Promise<SessionRecord | null> {
  const { userId, deviceId } = senderAddress;
  return ctx.withDeviceLocks(userId, deviceId, async () => {
    const session = await ctx.protocol!.getSession(senderAddress);
    if (!session) return null;
    const updatedSession = updateSessionRecordAfterReceive(session);
    const deviceRecord = await ctx.storage.getDeviceRecord(userId, deviceId);
    if (deviceRecord) {
      ctx.removeDeviceFromSessionIndex(userId, deviceId);
      ctx.indexSessionRecord(userId, deviceId, updatedSession);
      const relisted =
        isRemovedDevice(deviceRecord) && startedNewSession(previous, updatedSession);
      if (relisted) delete deviceRecord.removedAt;
      deviceRecord.session = updatedSession;
      deviceRecord.updatedAt = Date.now();
      await ctx.storage.setDeviceRecord(userId, deviceId, deviceRecord);
      if (relisted) reportRelisted(ctx.logger, ctx.events, userId, deviceId);
    }
    return updatedSession;
  });
}

/**
 * Receive and decrypt a SESAME message with receive-activated session convergence.
 */
export async function receiveSesameMessage(
  ctx: SesameReceiveContext,
  message: SesameMessage,
  receiveWork?: ReceiveWorkSeed
): Promise<Uint8Array> {
  if (!ctx.localUserId || !ctx.localDeviceId) {
    throw new SesameError('DefaultSesameManager not initialized', 'NOT_INITIALIZED');
  }

  if (!ctx.protocol) {
    throw new SesameError(
      'Signal Protocol manager not set. Call setProtocolManager() first.',
      'PROTOCOL_NOT_SET'
    );
  }

  // 1. Validate message is addressed to this device
  if (message.recipientUserId !== ctx.localUserId) {
    throw new SesameError(
      `Message not addressed to this user (expected ${ctx.localUserId}, got ${message.recipientUserId})`,
      'WRONG_RECIPIENT_USER'
    );
  }

  if (message.recipientDeviceId !== ctx.localDeviceId) {
    throw new SesameError(
      `Message not addressed to this device (expected ${ctx.localDeviceId}, got ${message.recipientDeviceId})`,
      'WRONG_RECIPIENT_DEVICE'
    );
  }

  ctx.logger.debug('SESAME: Receiving message', {
    category: 'E2EE',
    data: {
      operation: 'sesame-receive',
      senderUserId: message.senderUserId,
      senderDeviceId: message.senderDeviceId,
    },
  });

  // Deserialize ciphertext
  const ciphertext = deserializeCiphertext(message.ciphertext);
  const senderAddress = ProtocolAddress.create(message.senderUserId, message.senderDeviceId);

  // 3. Get session record and all decryption candidates
  const sessionRecord = await ctx.getSession(message.senderUserId, message.senderDeviceId);

  const candidates = SessionResolver.findDecryptingSessions(sessionRecord);

  // If no existing sessions, try protocol.decrypt() anyway - it handles PreKeyMessage
  // session establishment for first messages from new senders
  if (candidates.length === 0) {
    try {
      const result = await handlePreKeyMessage(ctx, message, senderAddress, ciphertext, receiveWork);

      // TRANSACTIONAL: Only persist after successful decrypt
      // This prevents session state corruption if decryption fails
      await persistPreKeyResult(ctx, senderAddress, result);

      ctx.logger.debug('SESAME: Session established from PreKeyMessage (persisted)', {
        category: 'E2EE',
        data: {
          operation: 'sesame-receive',
          senderUserId: message.senderUserId,
          senderDeviceId: message.senderDeviceId,
        },
      });

      return result.plaintext;
    } catch (error) {
      // TRANSACTIONAL: No session state was persisted, so no cleanup needed
      ctx.logger.debug('SESAME: PreKeyMessage handling failed, no sessions available', {
        category: 'E2EE',
        data: {
          operation: 'sesame-receive',
          senderUserId: message.senderUserId,
          senderDeviceId: message.senderDeviceId,
          error: (error as Error).message,
        },
      });
      // Preserve EncryptionError for client-layer handling (e.g., PREKEY_NOT_FOUND triggers key rotation)
      if (error instanceof EncryptionError) {
        throw error;
      }
      throw new DecryptionFailedError(message.sessionId, 0);
    }
  }

  // 4. Delegate once to protocol.decrypt() (which tries active + archived sessions internally)
  const previousActiveBaseKey = sessionRecord?.currentSession?.baseKey ?? null;
  let decryptedPlaintext: Uint8Array | null = null;
  try {
    const plaintextString = await ctx.protocol.decrypt(senderAddress, ciphertext, receiveWork);
    decryptedPlaintext = new TextEncoder().encode(plaintextString);
  } catch (error) {
    // Rethrow terminal / non-recoverable errors immediately without falling through to PreKey fallback.
    if (
      isSessionLockContention(error) ||
      error instanceof UntrustedIdentityError ||
      error instanceof DuplicatedMessageError ||
      error instanceof SessionWipedError ||
      (error instanceof EncryptionError &&
        error.code === EncryptionErrorCode.PREKEY_NOT_FOUND)
    ) {
      throw error;
    }
  }

  // 5. Handle successful decryption
  if (decryptedPlaintext && sessionRecord) {
    const updatedSession = await persistSessionAfterReceive(ctx, senderAddress, sessionRecord);
    const promotedBaseKey = updatedSession?.currentSession?.baseKey ?? null;
    if (
      promotedBaseKey &&
      promotedBaseKey !== previousActiveBaseKey &&
      candidates.some((c) => !c.isActive && c.baseKey === promotedBaseKey)
    ) {
      ctx.logger.debug('SESAME: Session convergence - archived session used', {
        category: 'E2EE',
        data: {
          operation: 'sesame-receive',
          senderUserId: message.senderUserId,
          senderDeviceId: message.senderDeviceId,
          baseKey: promotedBaseKey,
        },
      });
      ctx.events.onSessionConverged?.(senderAddress, promotedBaseKey);
    } else {
      ctx.logger.debug('SESAME: Message decrypted with active session', {
        category: 'E2EE',
        data: {
          operation: 'sesame-receive',
          senderUserId: message.senderUserId,
          senderDeviceId: message.senderDeviceId,
        },
      });
    }
    return decryptedPlaintext;
  }

  // 6. All sessions failed - try PreKeyMessage handling as fallback.
  //
  // This handles the device reset scenario. The sender has a new identity
  // key and is sending a PreKeyMessage, but we have an old session that
  // cannot decrypt it.
  ctx.logger.debug('SESAME: All existing sessions failed, trying PreKeyMessage fallback', {
    category: 'E2EE',
    data: {
      operation: 'sesame-receive',
      senderUserId: message.senderUserId,
      senderDeviceId: message.senderDeviceId,
      candidatesTried: candidates.length,
    },
  });

  try {
    const result = await handlePreKeyMessage(ctx, message, senderAddress, ciphertext, receiveWork);

    // TRANSACTIONAL: Only persist after successful decrypt
    // This prevents session state corruption if decryption fails
    await persistPreKeyResult(ctx, senderAddress, result);

    ctx.logger.debug('SESAME: Session established from PreKeyMessage fallback (persisted)', {
      category: 'E2EE',
      data: {
        operation: 'sesame-receive',
        senderUserId: message.senderUserId,
        senderDeviceId: message.senderDeviceId,
      },
    });

    return result.plaintext;
  } catch (error) {
    // TRANSACTIONAL: No session state was persisted, so no cleanup needed
    ctx.logger.debug('SESAME: PreKeyMessage fallback failed', {
      category: 'E2EE',
      data: {
        operation: 'sesame-receive',
        senderUserId: message.senderUserId,
        senderDeviceId: message.senderDeviceId,
        error: (error as Error).message,
      },
    });
    // Preserve EncryptionError for client-layer handling (e.g., PREKEY_NOT_FOUND triggers key rotation)
    if (error instanceof EncryptionError) {
      throw error;
    }
    throw new DecryptionFailedError(message.sessionId, candidates.length);
  }
}
