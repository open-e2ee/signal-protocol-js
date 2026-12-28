/**
 * DefaultSignalProtocolClient collaborator: lifecycle.
 *
 * Extracted from client/client.ts.
 */

import type { ClientCoreHost } from './client-host';
import {
  initializeManagerFromRetainedIdentities,
} from '../../internal/manager/manager';
import {
  runWipe,
} from '../../internal/session/wipe-epoch';
import type {
  RetainedIdentities,
} from '../../internal/manager/retained-identity';
import {
  DefaultSignalProtocolManager,
} from '../../internal/manager';
import type {
  IdentityType,
} from '../../keys';
import {
  createCompositeIdentityV1,
} from '../../keys/identity';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  getActiveIdentityTypes,
  type ProgressCallback,
  type SignalProtocolClientConfig,
} from '../config';
import * as PreKeyOps from '../prekeys/prekeys';
import * as SignalProtocolRelaySubscriptionOps from '../receive/signal-relay-subscription';
import {
  signalRelayReceiptJoinOf,
} from '../signal-relay-wire/signal-relay-receipt-join';
import {
  migrateOutgoingIntentRecords,
  migrateReceivedTimestampRecords,
  migrateRetryRequestRecords,
} from '../../local/store/reliability';
import { removeDistributionsFromMessageRecords } from '../groups/distribution-records';
import { ClientStartupCleanupError } from './startup-cleanup';

/**
 * Run post-construction startup: key initialization, migrations, content
 * recovery checks, cleanup sweeps, initial relay sync, and background drivers.
 */
export async function startClientLifecycle(
  host: ClientCoreHost,
  finalConfig: SignalProtocolClientConfig,
  retained?: RetainedIdentities
): Promise<void> {
  try {
    await host.initialize(retained);
    await hydratePersistedState(host);
    await migrateRetryRequestRecords(host._storage);
    await migrateReceivedTimestampRecords(host._storage, host.logger);
    await migrateOutgoingIntentRecords(host._storage);
    await applyContentRecoveryDecision(host);
    // A failed sweep fails the start and runs again at the next start.
    await removeDistributionsFromMessageRecords(
      host._storage,
      host.contentAdapter,
      host.logger
    );
    // Delete the handoff rows that a crash or a key write outside the
    // sender-key manager left behind. A failed sweep does not fail the start,
    // because a row with an old senderKeyId never matches the current key.
    try {
      await host.cipher.sweepSenderKeyHandoffs();
    } catch (sweepError) {
      host.logger.warn('Startup sender-key handoff sweep failed', {
        category: 'E2EE',
        data: { error: (sweepError as Error).message },
      });
    }

    // Cleanup expired sessions and resendable content on startup.
    try {
      await host.sesameManager.cleanupExpiredSessions();
      await host.resendableContent.sweep();
    } catch (cleanupError) {
      // Non-fatal: cleanup failures should not prevent client creation
      host.logger.debug('Startup session/record cleanup failed', {
        category: 'E2EE',
        data: { error: (cleanupError as Error).message },
      });
    }

    // Auto-sync to server if relay provided
    let syncFailed = false;
    if (finalConfig?.relay) {
      try {
        await syncToServer(host, finalConfig.onProgress);
      } catch (e) {
        host.logger.warn('Initial sync failed, client created in offline mode', {
          category: 'E2EE',
          data: { error: e },
        });
        syncFailed = true;
      }
    }
    host._syncStatus = finalConfig?.relay ? (syncFailed ? 'failed' : 'synced') : 'none';

    // Start relay subscription if relay is configured with onMessageDecrypted hook
    // Only subscribe if sync succeeded - subscriptions require a valid server session
    if (!syncFailed && finalConfig?.relay && finalConfig?.hooks?.onMessageDecrypted) {
      host.startRelaySubscription();
    }

    // Post the stored retry requests whose next attempt time has come, and
    // end the requests past their deadlines. Run the pending resend jobs.
    if (finalConfig?.relay) host.startRetryRequests();
    else void host.receiveQueue.start();

    // Validate sender keys config and warn on extreme values
    if (finalConfig?.senderKeys) {
      const sk = finalConfig.senderKeys;
      if (sk.maxChainAdvance !== undefined && sk.maxChainAdvance < 100) {
        host.logger.warn(
          'senderKeys.maxChainAdvance < 100 may reject legitimate delayed messages',
          {
            category: 'E2EE',
            data: { value: sk.maxChainAdvance },
          }
        );
      }
      if (sk.maxSkippedKeys !== undefined && sk.maxSkippedKeys > 10000) {
        host.logger.warn('senderKeys.maxSkippedKeys > 10000 may cause memory issues', {
          category: 'E2EE',
          data: { value: sk.maxSkippedKeys },
        });
      }
    }
  } catch (failure) {
    if (retained) {
      try {
        await host.stop();
      } catch (cleanupFailure) {
        throw new ClientStartupCleanupError(failure, cleanupFailure, () => host.stop());
      }
    }
    throw failure;
  }
}

// ============================================================================
// INITIALIZATION & SETUP
// ============================================================================

/**
 * Initialize the Signal Protocol on this device (private - called by create())
 *
 * Generates identity keys if they do not exist and prepares the client for use.
 */
export async function initialize(
host: ClientCoreHost,
retained?: RetainedIdentities
): Promise<void> {
  try {
    const types = getActiveIdentityTypes(host.config);
    if (retained) {
      if (!(host.manager instanceof DefaultSignalProtocolManager)) {
        throw new TypeError('Retained startup requires the SDK protocol manager.');
      }
      await initializeManagerFromRetainedIdentities(host.manager, types, retained);
    } else await host.manager.initialize(types);

    // Set local identity so manager knows who we are for session operations
    // This is needed even without server sync (local-only mode)
    host.manager.setLocalIdentity(host.userId, host.deviceId);

    // UserID is plain string, DeviceID is plain number - no cast needed
    await host.sesameManager.initialize(host.userId, host.deviceId);
    host.logger.debug('Signal Protocol initialized', {
      category: 'E2EE',
      data: { userId: host.userId, deviceId: host.deviceId },
    });
  } catch (error) {
    if (retained) throw error;
    throw new EncryptionError(
      'Failed to initialize Signal Protocol',
      EncryptionErrorCode.INITIALIZATION_FAILED,
      { originalError: error as Error }
    );
  }
}

/**
 * Sync the public prekey bundle to the configured relay.
 *
 * create() calls this automatically when config names a relay.
 * Callers can also run it manually to retry after a failed initial sync.
 *
 * Delegates to PreKeyOps.syncToServer for implementation.
 */
export async function syncToServer(
host: ClientCoreHost,
onProgress?: ProgressCallback
): Promise<void> {
  await PreKeyOps.syncToServer(host.ctx, onProgress);
  host._syncStatus = 'synced';
}

/**
 * Explicitly rotate this account's relay identity using a caller-authenticated
 * compare-and-swap commitment, then publish fresh prekeys for that namespace.
 * Normal sync and the managed device link never call this operation.
 */
export async function rotateAccountIdentity(
host: ClientCoreHost,
expectedCurrentCommitment: Uint8Array,
  identityType: IdentityType = 'aci'
): Promise<void> {
  if (!host.config.relay) {
    throw new EncryptionError(
      'Relay server not configured',
      EncryptionErrorCode.INITIALIZATION_FAILED
    );
  }
  if (expectedCurrentCommitment.length !== 32) {
    throw new Error('Expected current identity commitment must contain exactly 32 bytes');
  }
  const replacement = await host._storage.getIdentityKey(identityType);
  if (!replacement) {
    throw new Error(`Cannot rotate missing local ${identityType.toUpperCase()} identity`);
  }

  host._syncStatus = 'failed';
  try {
    await host.config.relay.rotateIdentityKey({
      userId: host.userId,
      deviceId: host.deviceId,
      identity: createCompositeIdentityV1(replacement),
      registrationId: replacement.registrationId,
      identityType,
      expectedCurrentCommitment,
    });
    await PreKeyOps.syncIdentityToServer(host.ctx, identityType);
    host._syncStatus = 'synced';
  } catch (error) {
    // A relay may have committed the CAS rotation before a later prekey
    // upload failed. Keep the client explicitly offline. syncToServer() is
    // the idempotent recovery operation for that availability-only gap.
    host._syncStatus = 'failed';
    throw error;
  }
}

// ============================================================================
// Key Recovery / Forced Rotation
// ============================================================================

/**
 * Force prekey rotation: generate new keys with fresh IDs and upload.
 *
 * Called automatically on stale prekey detection and as recovery for
 * PQXDH §4.13 identifier collisions.
 *
 * Delegates to PreKeyOps.regeneratePreKeysWithFreshIds for implementation.
 */
/**
 * Hydrate state from persistent storage.
 */
/**
 * Report the content recovery decision once, and delete the resendable
 * content that a refused store still holds from an earlier policy. The
 * clear deletes no sender key state, so the next group send needs no new
 * distribution.
 */
async function applyContentRecoveryDecision(
host: ClientCoreHost
): Promise<void> {
  const status = host._contentRecoveryStatus;
  const data = {
    level: status.level,
    mode: status.mode,
    atRest: status.atRest,
    keyCustody: status.keyCustody,
    reason: status.reason,
    groupMembershipSource: status.groupMembershipSource,
  };
  if (status.enabled) {
    if (status.groupMembershipSource === 'none') {
      host.logger.warn(
        'Content recovery has no group membership source, so the client refuses each group ' +
          'resend. Configure `groups` for managed groups, or set ' +
          '`protocol.contentRecovery.isCurrentMember` for ad hoc groups',
        { category: 'E2EE', data }
      );
    }
    if (status.level === 'co-located') {
      host.logger.warn(
        'Content recovery keeps resendable content in a store whose key shares its storage ' +
          "(protocol.contentRecovery.mode 'allow-co-located-key')",
        { category: 'E2EE', data }
      );
    }
    await host.resendableContent.keepContent();
    return;
  }
  if (status.reason === 'co-located-key-not-allowed') {
    host.logger.error(
      'Content recovery is off: the local store key shares the storage of the data. ' +
        "Use a keychain or application vault, or set protocol.contentRecovery.mode to 'allow-co-located-key'",
      { category: 'E2EE', data }
    );
  } else if (status.reason === 'unprotected-store') {
    host.logger.warn('Content recovery is off: the local store has no encryption at rest', {
      category: 'E2EE',
      data,
    });
  } else {
    host.logger.info('Content recovery is off by policy', { category: 'E2EE', data });
  }
  await host.resendableContent.clear();
}

/**
 * Delete expired resendable content before the first resendable group
 * send of the day. A failed sweep does not stop the send. The next sweep
 * deletes the content.
 */
export async function sweepResendableContentDaily(
host: ClientCoreHost
): Promise<void> {
  try {
    await host.resendableContent.sweepDaily();
  } catch (error) {
    host.logger.warn('Error cleaning up resendable content', {
      category: 'E2EE',
      data: { error: (error as Error).message },
    });
  }
}

async function hydratePersistedState(
host: ClientCoreHost
): Promise<void> {
  try {
    const stored = await host._storage.getMetadata('lastForcedPreKeyRotation');
    if (stored) {
      const timestamp = parseInt(stored, 10);
      if (!isNaN(timestamp) && timestamp > 0) {
        host.state.setLastPreKeyRotationTime(timestamp);
      }
    }
  } catch (error) {
    // Best-effort: if storage read fails, start with timestamp 0.
    // Next stale-prekey error will trigger rotation immediately (safe).
    host.logger.debug('Failed to hydrate persisted rotation state', {
      category: 'E2EE',
      data: { error: (error as Error).message },
    });
  }
}

export async function regeneratePreKeysWithFreshIds(
host: ClientCoreHost
): Promise<void> {
  const previous = host.state.getLastPreKeyRotationTime();
  host.state.setLastPreKeyRotationTime(Date.now());
  try {
    await PreKeyOps.regeneratePreKeysWithFreshIds(host.ctx);
    const now = Date.now();
    host.state.setLastPreKeyRotationTime(now);
    await host._storage.setMetadata('lastForcedPreKeyRotation', String(now));
  } catch (error) {
    host.state.setLastPreKeyRotationTime(previous);
    throw error;
  }
}

/** Verify server has correct keys after upload. */
async function verifyServerKeys(
host: ClientCoreHost,
signedPreKey: { keyId: number; publicKey: string },
  kyberPreKey: { keyId: number; publicKey: string } | null,
  operation: string
): Promise<void> {
  return PreKeyOps.verifyServerKeys(host.ctx, signedPreKey, kyberPreKey, operation);
}

/**
 * Force complete key reset (development/debugging only).
 *
 * Delegates to PreKeyOps.forceCompleteKeyReset for implementation.
 */
export async function forceCompleteKeyReset(
host: ClientCoreHost
): Promise<PreKeyOps.ForceKeyResetResult> {
  const result = await PreKeyOps.forceCompleteKeyReset(host.ctx);

  // Clear internal tracking state via state manager
  host.state.clearAll();

  return result;
}

/**
 * Stop the Signal Protocol client and clean up resources
 *
 * Call this when the user logs out or the app shuts down.
 * It starts the send of each batched delivery receipt, once each, and
 * unsubscribes from the relay server. Then it waits for delivery receipt
 * sends, with their app hooks, until one receipt deadline 5 s after stop()
 * starts. It waits for each receipt send that is in progress when stop()
 * starts, except a send that an earlier stop() stopped, and for the sends
 * that it starts. A delivery that finishes during the wait batches its
 * receipt. At the end of each wait, stop() sends the batches that wait and
 * waits for those sends until the same deadline. It does this again while
 * the deadline is not past. stop() holds the receipt batches from its
 * first flush until it clears its tracking state. During the hold,
 * stopRelaySubscription() does not send them, and stop() drops a receipt
 * batched after its last flush. At the deadline it stops each receipt
 * send that is left: a send that waits in an app hook stops, and that
 * receipt is not sent. A send that is in its relay call at the deadline
 * is waited for, and that receipt can still be sent. It also
 * waits for the SDK work of the deliveries and retry requests in progress.
 * Then it cleans up any pending operations.
 *
 * Apart from the receipt wait, it does not wait for app hooks, so a hook
 * can await stop(). A hook of a delivery receipt send that awaits stop()
 * holds stop() until the receipt deadline. stop() does not wait for read
 * and viewed receipt sends. When a hook returns after stop(), the SDK drops
 * the work after the hook and writes nothing more. The relay delivers the
 * envelope again after the next start.
 *
 * A call to startRelaySubscription() while stop() runs is refused and
 * logged; start again after stop() resolves. A stop() call that overlaps a
 * running stop() waits for it and settles as it settles.
 *
 * @example
 * ```typescript
 * // On logout
 * await signal.stop();
 * ```
 */
export async function stop(
host: ClientCoreHost
): Promise<void> {
  if (host.stopping) {
    // An overlapping call waits for the running stop() and settles as it
    // settles. No subscription can start during the run
    await host.stopping;
    return;
  }
  host.stopping = stopOnce(host);
  try {
    await host.stopping;
  } finally {
    host.stopping = undefined;
  }
}

/** The steps of one stop(). A stop() call that overlaps it waits for it. */
async function stopOnce(
host: ClientCoreHost
): Promise<void> {
  // stop() sets this.stopping before step 1 runs. So a stop() call from a
  // step, such as from a relay connection state listener in step 2, waits
  // for this run and does not start a second run. A subscription start
  // from a step is refused
  await Promise.resolve();

  // 0. Stop the retry request scheduler, the resend job driver, the send
  // driver, the group fetcher, the key transparency checks, and the
  // receive queue, so no pass starts. Step 4 waits for a pass in progress,
  // as for other relay work. A key transparency check in progress is not
  // relay work: it completes in the background and starts no other check
  host.retryLifecycleStarted = false;
  host.keyTransparency?.stop();
  host.retryRequests.stop();
  host.resendJobs.stop();
  host.sendIntents.stop();
  host.groupFetcher?.stop();
  host.groupKeySync?.stop();
  host.receiveQueue.stop();
  host.resendJobsOnConnect?.();
  host.resendJobsOnConnect = undefined;
  host.sendDriverOnConnect?.();
  host.sendDriverOnConnect = undefined;
  host.receiptIntakeUnsubscribe?.();
  host.receiptIntakeUnsubscribe = undefined;
  const receiptDeadline = Date.now() + SignalProtocolRelaySubscriptionOps.STOP_RECEIPT_FLUSH_MS;
  const receiptSends = [
    ...[...host.deliveryReceiptSends]
      .filter(([work]) => !work.stopSignal.aborted)
      .map(([, send]) => send),
    ...host.flushPendingDeliveryReceipts(),
  ];
  const receiptAccumulator = host.signalRelaySubscriptionState.receiptAccumulator;
  receiptAccumulator.held = true;
  try {
    // 2. Stop relay subscription. Clear it before the call, so a call that
    // the unsubscribe makes does not unsubscribe it again. If the call
    // throws, put it back, so the next stop() calls it again
    const signalProtocolRelayUnsubscribe = host.signalProtocolRelayUnsubscribe;
    host.signalProtocolRelayUnsubscribe = undefined;
    if (signalProtocolRelayUnsubscribe) {
      try {
        signalProtocolRelayUnsubscribe();
      } catch (error) {
        host.signalProtocolRelayUnsubscribe ??= signalProtocolRelayUnsubscribe;
        throw error;
      }
      host.logger.debug('Relay subscription stopped', { category: 'E2EE' });
    }

    // 3. Stop all relay work except the delivery receipt sends, then wait
    // for the receipt sends of step 1, with their app hooks, until the
    // receipt deadline. A delivery, a receive queue pass, or a retry request
    // whose app hook returns during the wait writes nothing more. The relay
    // delivers an unacknowledged envelope again after the next start, and
    // the receive queue runs a stored receive record again at the next
    // start. A receipt send is not stopped here, because the relay has the
    // acknowledgment of its messages and does not deliver them again
    if (receiptSends.length > 0) {
      host.state.signalRelayWork.stopAllExcept(new Set(host.deliveryReceiptSends.keys()));
      await host.waitForStopReceiptSends(receiptSends, receiptDeadline - Date.now());
    }

    // 4. Stop the relay work in progress and wait for its SDK work. Work
    // that waits in an app hook is not awaited. It writes nothing after
    // the hook, and the relay delivers it again after the next start. So a
    // receipt send that waits in an app hook after the deadline stops, and
    // that receipt is not sent. A receipt send that is still in its relay
    // call is waited for, and that receipt can still be sent
    await host.state.signalRelayWork.settle();

    // 5. A delivery can finish during steps 3, 4, and 5, and the relay does
    // not deliver it again. A delivery that waits for the Relay reply to its
    // acknowledgment gets no reply after the unsubscribe, so release it to
    // its E2EE receipt. Send the receipts that such deliveries batched,
    // wait for them until the same receipt deadline, and stop what is left
    // as step 4 does. Do this again while a batch waits and the deadline
    // is not past
    const receiptJoin = host.signalProtocolRelay === undefined ? undefined : signalRelayReceiptJoinOf(host.signalProtocolRelay);
    do {
      receiptJoin?.release();
      const lateReceiptSends = host.flushPendingDeliveryReceipts();
      if (lateReceiptSends.length === 0) break;
      await host.waitForStopReceiptSends(lateReceiptSends, receiptDeadline - Date.now());
      await host.state.signalRelayWork.settle();
    } while (Date.now() < receiptDeadline);

    // 6. Release a delivery that started to wait for its reply after the
    // last release, so that no reply timer batches its receipt after
    // stop(). Then clear internal tracking state via state manager. This
    // drops the receipts batched after the last flush of step 5, which is
    // the last flush before the deadline or the first flush after step 4.
    // Then the hold ends, and new batches set their timers again
    receiptJoin?.release();
    host.state.clearForStop();
  } finally {
    receiptAccumulator.held = false;
  }

  // 7. Cleanup expired Sesame sessions
  try {
    await host.sesameManager.cleanupExpiredSessions();
  } catch (error) {
    host.logger.warn('Error cleaning up Sesame sessions', {
      category: 'E2EE',
      data: { error: (error as Error).message },
    });
  }

  // 8. Cleanup expired resendable content (SESAME spec §6.2 and the send log)
  try {
    const deleted = await host.resendableContent.sweep();
    if (deleted.messageRecords > 0 || deleted.sendLogEntries > 0) {
      host.logger.debug('Cleaned up expired resendable content', {
        category: 'E2EE',
        data: deleted,
      });
    }
  } catch (error) {
    // Log but do not fail stop
    host.logger.warn('Error cleaning up resendable content', {
      category: 'E2EE',
      data: { error: (error as Error).message },
    });
  }

  host.logger.debug('DefaultSignalProtocolClient stopped', {
    category: 'E2EE',
    data: { userId: host.userId, deviceId: host.deviceId },
  });
}

/**
 * Clear all encryption data
 *
 * WARNING: This permanently deletes all keys and sessions.
 * Use only for local development or when resetting the app.
 */
export async function clearAllData(
host: ClientCoreHost
): Promise<void> {
  await runWipe(host._storage, () => host._storage.clearAllKeys());
  host.logger.warn('All encryption data cleared', {
    category: 'E2EE',
    data: { userId: host.userId },
  });
}

// ============================================================================
// PRIVATE METHODS
// ============================================================================

/**
 * Sanitize config for logging (remove sensitive data)
 */
export function sanitizeConfig(
host: ClientCoreHost,
config: SignalProtocolClientConfig
): Record<string, unknown> {
  return {
    hasStorage: !!config.storage,
    hasProtocolManager: !!config.protocolManager,
    enableDebugLogging: config.enableDebugLogging,
    throwDetailedErrors: config.throwDetailedErrors,
  };
}

/**
 * Delete the stale Sesame device records in the background. A removed
 * device record goes when its removal is older than `maxLatency`. The
 * receive queue runs it once in each run, after its resume. A failure is
 * logged, and the next run tries again.
 */
export function cleanupStaleDeviceRecords(
host: ClientCoreHost
): void {
  host.sesameManager.cleanupStaleRecords().catch((error: unknown) => {
    host.logger.warn('Stale device record cleanup failed', {
      category: 'E2EE',
      data: { error: (error as Error).message },
    });
  });
}
