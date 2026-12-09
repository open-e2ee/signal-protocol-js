/**
 * Session management operations for SignalProtocolClient
 *
 * Extracted from DefaultSignalProtocolClient class to reduce file size.
 * Handles session establishment, deletion, and archiving.
 */

import type {
  CompositeIdentityV1,
  ContactIdentityRecord,
  IdentityType,
  PreKeyBundle,
} from '../keys';
import {
  compositeIdentitiesEqual,
  createCompositeIdentityV1,
  deriveIdentityCommitment,
} from '../keys/identity';
import { EncryptionError, EncryptionErrorCode } from '../types';
import { ProtocolAddress } from '../types/address';
import { callHook } from './event-hooks';
import { rethrowSignalProtocolRelayWorkStopped } from './signal-relay-work';
import type { SafetyNumberConfirmation, SignalProtocolClientContext, SafetyNumber } from './types';
import type { SessionHealthResult, SessionHealthIssue, SessionHealthStatus } from './types';
import type { SesameManager } from '../internal/sesame/types';
import {
  DefaultSignalProtocolManager,
  type UnacknowledgedSessionReplacement,
} from '../internal/manager';
import type { Base64 } from '../types/utils';
import * as CryptoUtils from '../internal/crypto';
import { generateCompositeSafetyNumber } from '../safety';
import { withRetry } from '../utils/retry';
import {
  withSessionLock,
  withSessionLocks,
  withUserRecordLock,
} from '../internal/session/record-locks';

/**
 * Start a session and return the base key of the session that the start
 * committed. The SDK protocol manager returns that key. A manager from the
 * internal test seam returns nothing, so the key is then read from the store
 * after the start, and a writer between the start and the read can change it.
 */
async function startSessionForBaseKey(
  ctx: SignalProtocolClientContext,
  remoteAddress: ProtocolAddress,
  prekeyBundle: PreKeyBundle,
  recipientIdentityType: IdentityType
): Promise<Base64 | undefined> {
  if (ctx.manager instanceof DefaultSignalProtocolManager) {
    return ctx.manager.startSessionForBaseKey(remoteAddress, prekeyBundle, recipientIdentityType);
  }
  await ctx.manager.startSession(remoteAddress, prekeyBundle, recipientIdentityType);
  const sessionRecord = await ctx.storage.getSessionRecord(remoteAddress);
  return sessionRecord?.currentSession?.baseKey;
}

/**
 * Establish a new session with a partner
 *
 * Performs PQXDH key exchange using partner's prekey bundle to establish
 * a Triple Ratchet session for end-to-end encrypted communication.
 *
 * @param ctx - Client context with dependencies
 * @param sesameManager - Sesame manager for multi-device support
 * @param remoteAddress - Partner's protocol address (userId + deviceId)
 * @param prekeyBundle - Partner's prekey bundle (fetched from server)
 */
export {};
export async function establishSession(
  ctx: SignalProtocolClientContext,
  sesameManager: SesameManager,
  remoteAddress: ProtocolAddress,
  prekeyBundle: PreKeyBundle,
  recipientIdentityType: IdentityType = 'aci'
): Promise<void> {
  const sessionId = ProtocolAddress.toString(remoteAddress);

  try {
    const baseKey = await withRetry(
      () => startSessionForBaseKey(ctx, remoteAddress, prekeyBundle, recipientIdentityType),
      {
        operationName: 'establishSession',
        maxRetries: 2,
        baseDelay: 1000,
      }
    );

    // Register the started session with SESAME for multi-device support. The
    // start released the session lock, so a delete or an identity rotation
    // can remove the session, or another writer can replace it, before the
    // registration. The registration names the started session by the base
    // key that the start committed, and it writes nothing when the current
    // session has another base key. The start still resolves: the session
    // that the start stored is gone or replaced.
    const registered =
      baseKey !== undefined &&
      (await sesameManager.registerStartedSession(
        remoteAddress.userId,
        remoteAddress.deviceId,
        baseKey
      ));
    if (!registered) {
      ctx.logger.debug('Started session changed before its registration', {
        category: 'E2EE',
        data: { sessionId },
      });
    }

    ctx.logger.debug('Session established', {
      category: 'E2EE',
      data: { sessionId, remoteAddress: ProtocolAddress.toString(remoteAddress) },
    });

    // Call hook: session established
    await callHook(ctx.hooks, 'onSessionEstablished', sessionId, remoteAddress.userId);
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    if (error instanceof EncryptionError) {
      throw error;
    }
    throw new EncryptionError(
      `Failed to establish session for ${ProtocolAddress.toString(remoteAddress)}`,
      EncryptionErrorCode.SESSION_CORRUPTED,
      { originalError: error as Error }
    );
  }
}

/**
 * Replace the unacknowledged sessions of one send in one locked step. With the SDK
 * manager, every new session is built before the first write, and the
 * decision and the writes run under the session locks that also order the
 * acknowledgment of a received message. A session that is acknowledged or
 * replaced before the locks is kept and gets no registration and no hook.
 *
 * After the writes, Sesame registers each new session by the base key that
 * its commit stored, and the onSessionEstablished and onSessionArchived hooks
 * run for each device.
 *
 * A custom protocol manager has no locked replacement. Each device then gets
 * a check and a separate `establishSession`, and a decision can be stale by
 * the time its session lock is taken.
 *
 * @returns The addresses whose sessions were replaced.
 */
export async function replaceUnacknowledgedSessions(
  ctx: SignalProtocolClientContext,
  sesameManager: SesameManager,
  replacements: readonly UnacknowledgedSessionReplacement[]
): Promise<ProtocolAddress[]> {
  const manager = ctx.manager;
  if (!(manager instanceof DefaultSignalProtocolManager)) {
    const replaced: ProtocolAddress[] = [];
    for (const { address, bundle, baseKey, identityType } of replacements) {
      const current = (await ctx.storage.getSessionRecord(address))?.currentSession;
      if (current?.baseKey !== baseKey || current.hasReceivedMessage !== false) continue;
      await establishSession(ctx, sesameManager, address, bundle, identityType);
      await callHook(ctx.hooks, 'onSessionArchived', ProtocolAddress.toString(address));
      replaced.push(address);
    }
    return replaced;
  }
  try {
    const replaced = await manager.replaceUnacknowledgedSessionsForBaseKeys(replacements);
    for (const { address, baseKey } of replaced) {
      const sessionId = ProtocolAddress.toString(address);
      // The replacement released the session locks, so another writer can
      // remove or replace a new session before its registration. As after a
      // session start, the registration names the new session by the base
      // key that its commit stored, and it writes nothing when the current
      // session has another base key.
      const registered = await sesameManager.registerStartedSession(
        address.userId,
        address.deviceId,
        baseKey
      );
      if (!registered) {
        ctx.logger.debug('Started session changed before its registration', {
          category: 'E2EE',
          data: { sessionId },
        });
      }
      ctx.logger.debug('Session established', {
        category: 'E2EE',
        data: { sessionId, remoteAddress: sessionId },
      });
      await callHook(ctx.hooks, 'onSessionEstablished', sessionId, address.userId);
      await callHook(ctx.hooks, 'onSessionArchived', sessionId);
    }
    return replaced.map(({ address }) => address);
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    if (error instanceof EncryptionError) {
      throw error;
    }
    throw new EncryptionError(
      'Failed to replace the unacknowledged sessions',
      EncryptionErrorCode.SESSION_CORRUPTED,
      { originalError: error as Error }
    );
  }
}

/**
 * Check if a session exists
 *
 * @param ctx - Client context with dependencies
 * @param remoteAddress - Remote device's protocol address
 * @returns True if session exists
 */
export async function hasSession(
  ctx: SignalProtocolClientContext,
  remoteAddress: ProtocolAddress
): Promise<boolean> {
  const record = await ctx.storage.getSessionRecord(remoteAddress);
  return record?.currentSession !== null && record?.currentSession !== undefined;
}

/**
 * Delete a session
 *
 * Use this to reset encryption for a session (e.g., after a security incident).
 * You will need to establish a new session before sending/receiving messages.
 *
 * @param ctx - Client context with dependencies
 * @param remoteAddress - Remote device's protocol address
 */
export async function deleteSession(
  ctx: SignalProtocolClientContext,
  remoteAddress: ProtocolAddress
): Promise<void> {
  const sessionId = ProtocolAddress.toString(remoteAddress);
  try {
    // A send or a receive that holds the session lock writes the session at
    // its end, so the delete waits for it. The log and the hook run after the
    // release.
    await withSessionLock(ctx.storage, remoteAddress, () =>
      ctx.storage.deleteSessionRecord(remoteAddress)
    );
    ctx.logger.debug('Session deleted', {
      category: 'E2EE',
      data: { sessionId },
    });

    // Call hook: session deleted
    await callHook(ctx.hooks, 'onSessionDeleted', sessionId);
  } catch (error) {
    throw new EncryptionError(
      `Failed to delete session for ${sessionId}`,
      EncryptionErrorCode.SESSION_CORRUPTED,
      { originalError: error as Error }
    );
  }
}

/**
 * Explicitly accept a changed per-user composite identity and discard every
 * local session bound to the superseded tuple. Detection alone never mutates
 * trust. Callers must authenticate the replacement out of band first.
 */
export async function acceptIdentityRotation(
  ctx: SignalProtocolClientContext,
  userId: string,
  identity: CompositeIdentityV1,
  identityType: IdentityType = 'aci'
): Promise<ContactIdentityRecord> {
  const trustAddress = ProtocolAddress.create(userId, 1);
  // A rotation to the identity that the store trusts deletes the sessions of
  // that identity. The check runs first, and again under the user lock, in
  // the same hold as the write, so a rotation that another call accepted in
  // between is not accepted twice.
  const refuseTrustedIdentity = async (): Promise<void> => {
    const current = await ctx.storage.getContactIdentity(trustAddress, identityType);
    if (current && compositeIdentitiesEqual(current.identity, identity)) {
      throw new Error('The supplied identity is already the trusted identity');
    }
  };
  await refuseTrustedIdentity();
  // The rotation deletes every session of the user. It takes the session lock
  // of each stored session first, in the lexical order of the lock keys, and
  // then the user lock, as the lock order requires. A first session of an
  // address commits under the user lock too, so the second list, under the
  // user lock, holds every session that the write deletes. A session that a
  // start stored after the first list makes the second list longer; the
  // locks are then released and taken again for the longer list.
  for (let attempt = 1; attempt <= ROTATION_LOCK_ATTEMPTS; attempt++) {
    const addresses = await sessionAddressesOfUser(ctx, userId);
    const locked = new Set(addresses.map(ProtocolAddress.toString));
    const rotated = await withSessionLocks(ctx.storage, addresses, () =>
      withUserRecordLock(ctx.storage, userId, async () => {
        const now = await sessionAddressesOfUser(ctx, userId);
        if (now.some((address) => !locked.has(ProtocolAddress.toString(address)))) return null;
        await refuseTrustedIdentity();
        return await ctx.storage.acceptContactIdentityRotationAndDeleteSessions(
          trustAddress,
          identity,
          identityType
        );
      })
    );
    if (rotated !== null) return rotated;
  }
  throw new Error(
    `The sessions of ${userId} changed during ${ROTATION_LOCK_ATTEMPTS} attempts to accept the identity rotation`
  );
}

/** The number of times a rotation lists and locks the sessions of the user. */
const ROTATION_LOCK_ATTEMPTS = 3;

/**
 * The address of each stored session of `userId`: the remote address of the
 * current state and of each archived state of the user.
 */
async function sessionAddressesOfUser(
  ctx: SignalProtocolClientContext,
  userId: string
): Promise<ProtocolAddress[]> {
  const addresses = new Map<string, ProtocolAddress>();
  for (const record of await ctx.storage.getSessionsForUser(userId)) {
    const states = [record.currentSession, ...Object.values(record.archivedSessions)];
    for (const state of states) {
      const address = state?.remoteAddress;
      if (address?.userId !== userId) continue;
      addresses.set(ProtocolAddress.toString(address), address);
    }
  }
  return [...addresses.values()];
}

/**
 * Archive a session after a stale-device response.
 *
 * Moves current session to inactive list, preserving it for delayed message decryption.
 * Per SESAME §3.2: "previously active session is moved to the head of the inactive sessions list"
 *
 * Use this when handling stale device errors (410) - the old session may still be needed
 * to decrypt messages that were in-flight during the session refresh.
 *
 * @param ctx - Client context with dependencies
 * @param remoteAddress - Remote device's protocol address
 */
export async function archiveSession(
  ctx: SignalProtocolClientContext,
  remoteAddress: ProtocolAddress
): Promise<void> {
  const sessionId = ProtocolAddress.toString(remoteAddress);
  try {
    // The archive reads and writes the session under the session lock, as a
    // send and a receive do. The log and the hook run after the release.
    await withSessionLock(ctx.storage, remoteAddress, () =>
      ctx.storage.archiveCurrentSession(remoteAddress, null)
    );
    ctx.logger.debug('Session archived', {
      category: 'E2EE',
      data: { sessionId },
    });

    // Call hook: session archived
    await callHook(ctx.hooks, 'onSessionArchived', sessionId);
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    throw new EncryptionError(
      `Failed to archive session for ${sessionId}`,
      EncryptionErrorCode.SESSION_CORRUPTED,
      { originalError: error as Error }
    );
  }
}

/**
 * Get session health and diagnostic information
 *
 * Provides detailed health status for encryption with a specific user,
 * including key status, session state, and actionable recommendations.
 *
 * @param ctx - Client context with dependencies
 * @param userId - The user ID to check session health for
 * @returns SessionHealthResult with status and detailed diagnostics
 */
export async function getSessionHealth(
  ctx: SignalProtocolClientContext,
  userId: string
): Promise<SessionHealthResult> {
  const now = Date.now();
  const issues: SessionHealthIssue[] = [];

  // Check our own key status
  const [hasIdentityKey, signedPreKey, kyberPreKey] = await Promise.all([
    ctx.storage.hasIdentityKey(),
    ctx.storage.getEcSignedPreKey(),
    ctx.storage.getKyberPreKey(),
  ]);

  const hasSignedPreKey = !!signedPreKey;
  const hasKyberPreKey = !!kyberPreKey;

  // Calculate key ages in days
  const signedPreKeyAgeDays = signedPreKey
    ? Math.floor((now - signedPreKey.timestamp) / (24 * 60 * 60 * 1000))
    : 0;
  const kyberPreKeyAgeDays = kyberPreKey
    ? Math.floor((now - kyberPreKey.timestamp) / (24 * 60 * 60 * 1000))
    : 0;

  const ROTATION_THRESHOLD_DAYS = 7;
  const needsRotation =
    signedPreKeyAgeDays >= ROTATION_THRESHOLD_DAYS || kyberPreKeyAgeDays >= ROTATION_THRESHOLD_DAYS;

  // Check if we have sessions with this user
  const sessions = await ctx.storage.getSessionsForUser(userId);
  const sessionExists = sessions.length > 0;

  // Add issues based on checks
  if (!hasIdentityKey) {
    issues.push({
      code: 'NO_IDENTITY_KEY',
      severity: 'error',
      message: 'Identity key not configured',
    });
  }

  if (!hasSignedPreKey) {
    issues.push({
      code: 'NO_SIGNED_PREKEY',
      severity: 'error',
      message: 'Signed prekey not configured',
    });
  }

  if (needsRotation) {
    issues.push({
      code: 'KEY_ROTATION_NEEDED',
      severity: 'warning',
      message: 'Key rotation recommended',
      details: { signedPreKeyAgeDays, kyberPreKeyAgeDays },
    });
  }

  if (!sessionExists) {
    issues.push({
      code: 'NO_SESSION',
      severity: 'warning',
      message: 'No active session with this user',
    });
  }

  // Determine overall status
  const hasErrors = issues.some((i) => i.severity === 'error');
  const hasWarnings = issues.some((i) => i.severity === 'warning');

  let status: SessionHealthStatus;
  if (hasErrors) {
    status = 'error';
  } else if (hasWarnings) {
    status = 'warning';
  } else {
    status = 'healthy';
  }

  // Generate summary message
  let message = 'Session is active';
  if (status === 'error') {
    message = issues.find((i) => i.severity === 'error')?.message || 'Session error';
  } else if (status === 'warning') {
    message = issues.find((i) => i.severity === 'warning')?.message || 'Session needs attention';
  }

  return {
    status,
    sessionExists,
    issues,
    keyStatus: {
      hasIdentityKey,
      hasSignedPreKey,
      hasKyberPreKey,
      signedPreKeyAgeDays,
      kyberPreKeyAgeDays,
      needsRotation,
    },
    checkedAt: now,
    message,
  };
}

/**
 * Verify identity with another user via Safety Number
 *
 * Generates a safety number that can be compared out-of-band to verify
 * the identity of a conversation partner.
 *
 * @param ctx - Client context with dependencies
 * @param userId - User ID to verify
 * @returns SafetyNumber for verification
 */
export async function verify(
  ctx: SignalProtocolClientContext,
  userId: string,
  identityType: IdentityType = 'aci'
): Promise<SafetyNumber> {
  // Get our identity key
  const myIdentityKey = await ctx.storage.getIdentityKey(identityType);
  if (!myIdentityKey) {
    throw new EncryptionError(
      'Identity key not found - client not initialized',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }

  const trustAddress = ProtocolAddress.create(userId, 1);
  const trustRecord = await ctx.storage.getContactIdentity(trustAddress, identityType);
  if (!trustRecord) {
    throw new EncryptionError(
      `No pinned identity exists for user ${userId}`,
      EncryptionErrorCode.UNTRUSTED_IDENTITY
    );
  }

  // The pinned tuple is the trust object. The relay is checked for consistency,
  // but is never allowed to select which tuple the user sees.
  if (!ctx.relay) {
    throw new EncryptionError(
      'Relay server required to verify identity',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }

  const signalRelayIdentity = await ctx.relay.getIdentityKey(userId, identityType);
  if (!signalRelayIdentity) {
    throw new EncryptionError(
      `Identity key not found for user ${userId}`,
      EncryptionErrorCode.SESSION_NOT_FOUND
    );
  }
  if (!compositeIdentitiesEqual(signalRelayIdentity, trustRecord.identity)) {
    throw new EncryptionError(
      `Relay identity does not match the pinned identity for user ${userId}`,
      EncryptionErrorCode.IDENTITY_MISMATCH
    );
  }

  // Generate safety number
  const safetyNum = generateCompositeSafetyNumber(
    createCompositeIdentityV1(myIdentityKey),
    trustRecord.identity,
    ctx.userId,
    userId,
    identityType
  );

  const fingerprint = CryptoUtils.hexToBytes(safetyNum.hex);

  return {
    numeric: safetyNum.numeric,
    fingerprint,
    userId,
    identityType,
    trustState: trustRecord.trustState,
    confirmation: {
      version: 2,
      userId,
      identityType,
      fingerprint: CryptoUtils.bytesToBase64(fingerprint),
      remoteIdentityCommitment: CryptoUtils.bytesToBase64(
        deriveIdentityCommitment(trustRecord.identity)
      ),
    },
  };
}

/** Promote only the exact tuple after the application completes authenticated comparison. */
export async function confirmSafetyNumber(
  ctx: SignalProtocolClientContext,
  confirmation: SafetyNumberConfirmation
): Promise<void> {
  if (confirmation.version !== 2) {
    throw new Error(`Unsupported safety-number confirmation version: ${String(confirmation.version)}`);
  }
  const { userId, identityType } = confirmation;
  const trustAddress = ProtocolAddress.create(userId, 1);
  const trustRecord = await ctx.storage.getContactIdentity(trustAddress, identityType);
  if (!trustRecord) {
    throw new EncryptionError(
      `No pinned identity exists for user ${userId}`,
      EncryptionErrorCode.UNTRUSTED_IDENTITY
    );
  }

  const expectedCommitment = deriveIdentityCommitment(trustRecord.identity);
  const suppliedCommitment = CryptoUtils.base64ToBytes(confirmation.remoteIdentityCommitment);
  if (!CryptoUtils.constantTimeEqual(expectedCommitment, suppliedCommitment)) {
    throw new EncryptionError(
      `Safety-number confirmation does not match the pinned identity for user ${userId}`,
      EncryptionErrorCode.IDENTITY_MISMATCH
    );
  }

  const myIdentityKey = await ctx.storage.getIdentityKey(identityType);
  if (!myIdentityKey) {
    throw new EncryptionError(
      'Identity key not found - client not initialized',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }
  const recomputed = generateCompositeSafetyNumber(
    createCompositeIdentityV1(myIdentityKey),
    trustRecord.identity,
    ctx.userId,
    userId,
    identityType
  );
  const suppliedFingerprint = CryptoUtils.base64ToBytes(confirmation.fingerprint);
  if (!CryptoUtils.constantTimeEqual(CryptoUtils.hexToBytes(recomputed.hex), suppliedFingerprint)) {
    throw new EncryptionError(
      `Safety-number confirmation does not match the displayed value for user ${userId}`,
      EncryptionErrorCode.IDENTITY_MISMATCH
    );
  }

  if (!ctx.relay) {
    throw new EncryptionError(
      'Relay server required to confirm identity',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }
  const signalRelayIdentity = await ctx.relay.getIdentityKey(userId, identityType);
  if (!signalRelayIdentity) {
    throw new EncryptionError(
      `Identity key not found for user ${userId}`,
      EncryptionErrorCode.SESSION_NOT_FOUND
    );
  }
  if (!compositeIdentitiesEqual(signalRelayIdentity, trustRecord.identity)) {
    throw new EncryptionError(
      `Relay identity changed after safety-number display for user ${userId}`,
      EncryptionErrorCode.IDENTITY_MISMATCH
    );
  }
  await ctx.storage.verifyContactIdentity(
    trustAddress,
    trustRecord.identity,
    identityType,
    expectedCommitment
  );
}

/**
 * Clean up expired message keys for a session
 *
 * Signal Protocol Section 8.4 recommends deleting message keys older than
 * one week to avoid excessive storage. This method explicitly triggers cleanup.
 *
 * @param ctx - Client context with dependencies
 * @param remoteAddress - Remote party's protocol address (userId:deviceId)
 * @returns true if cleanup succeeded, false otherwise
 */
export async function cleanupExpiredKeys(
  ctx: SignalProtocolClientContext,
  remoteAddress: ProtocolAddress
): Promise<boolean> {
  const sessionId = ProtocolAddress.toString(remoteAddress);
  try {
    // Count stored keys before cleanup.
    const recordBefore = await ctx.storage.getSessionRecord(remoteAddress);
    const keyCountBefore =
      recordBefore?.currentSession?.receiverChains?.reduce(
        (sum, chain) => sum + chain.messageKeys.length,
        0
      ) ?? 0;

    await ctx.manager.cleanupExpiredKeys(remoteAddress);

    // Count stored keys after cleanup.
    const recordAfter = await ctx.storage.getSessionRecord(remoteAddress);
    const keyCountAfter =
      recordAfter?.currentSession?.receiverChains?.reduce(
        (sum, chain) => sum + chain.messageKeys.length,
        0
      ) ?? 0;
    const removedCount = keyCountBefore - keyCountAfter;

    ctx.logger.debug('Expired message keys cleaned up', {
      category: 'E2EE',
      data: { sessionId, removedCount },
    });

    // Call hook: keys cleaned up
    if (removedCount > 0) {
      await callHook(ctx.hooks, 'onKeysCleanedUp', sessionId, removedCount);
    }

    return true;
  } catch (error) {
    if (ctx.config?.enableDebugLogging) {
      ctx.logger.error('Failed to cleanup expired keys', {
        category: 'E2EE',
        error: error as Error,
      });
    }
    return false;
  }
}

/**
 * Get encryption statistics
 *
 * @param ctx - Client context with dependencies
 * @returns Statistics about sessions, keys, and usage
 */
export async function getStats(ctx: SignalProtocolClientContext): Promise<{
  hasIdentityKey: boolean;
  sessionCount: number;
  oneTimePreKeysCount: number;
}> {
  const [hasIdentityKey, oneTimePreKeys, sessionCount] = await Promise.all([
    ctx.storage.hasIdentityKey(),
    ctx.storage.getEcOneTimePreKeys(),
    ctx.storage.getSessionCount(),
  ]);

  return {
    hasIdentityKey,
    sessionCount,
    oneTimePreKeysCount: oneTimePreKeys.length,
  };
}
