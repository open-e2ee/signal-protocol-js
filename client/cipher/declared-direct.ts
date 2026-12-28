/**
 * SignalProtocolServiceCipher collaborator: declared-direct.
 *
 * Extracted from client/signal-service-cipher.ts.
 */

import type { ServiceCipherHost } from './cipher-host';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  type SesameMessage,
} from '../../internal/sesame/types';
import type {
  SendResult,
} from '../contracts/types';
import * as CryptoUtils from '../../internal/crypto';
import {
  type GroupKeySyncDevice,
} from '../../internal/groups/key-sync-ledger';
import {
  completeOutgoingMessageIntent,
  completeOutgoingSyncPhase,
  getOutgoingMessageIntent,
  markOutgoingDeviceSetUnresolved,
  outgoingDestinationProgressKey,
  outgoingMessageIntentResult,
  repairOutgoingDeviceSet,
  reconcileOutgoingSyncMessages,
  type StoredOutgoingDeviceMessage,
  type StoredOutgoingMessageIntent,
} from '../../local/store/reliability';
import {
  rethrowSignalProtocolRelayWorkStopped,
} from '../signal-relay-wire/signal-relay-work';
import {
  aggregateSignalProtocolRelayAcceptance,
  isConflictAcceptance,
  sendResultAcceptance,
  type SignalProtocolRelayPostAcceptance,
} from '../signal-relay-wire/signal-relay-acceptance';
import {
  SendCallEvidence,
  sendDestinations,
} from '../send/send-deadline';
import {
  markDeviceSetRefusal,
} from '../../remote/signal-relay/device-set';
import { markSignalProtocolRelayProtocolError, SignalProtocolRelayProtocolError, runDeviceSetPhase, waitUnlessStopped, type DeviceSetAccountRepair, type DeviceSetDevice, type DeviceSetPhase, type DeviceSetPost, syncPostReceipts, uncheckedDeclaredPost, type DeclaredPostReceipt, type DeclaredSyncOutcome } from '../send/device-set-reconciliation';

import {
  type SyncCopyRebuild,
} from '../groups/outbox';
import {
  type ResolvedSealedSenderContext,
} from './sealed-sender';
import {
  syncMessageId,
  storedRefusal,
  syncDestination,
  storedDeviceSetUnresolved,
  declaredDeviceKey,
  acceptedSyncDevices,
  unremovedDeviceIds,
  type DevicePostControl,
  type DeclaredPhaseRun,
  type SyncPayloadTarget,
  type SendSessionCallbacks,
} from './cipher-contracts';

/**
 * Run one declared phase of a send until the relay accepts every post.
 *
 * Each pass posts every message of the phase, and each post declares every
 * device of its account that the phase addresses. A device that an earlier
 * pass posted gets its stored bytes again. After a refusal, the repair
 * archives and removes each extra device, refreshes the session of each
 * stale device, starts a session with each missing device, and encrypts the
 * message again only for each refreshed or added device. A listed device
 * with no prekey bundle gets no message, so the next pass declares the
 * account without it and the relay refuses the account again. The repair
 * write stores each such device in the intent, so a replay after a restart
 * or a stop starts a session with it before its first post.
 *
 * An account whose stored devices all lack a bundle has no post, so the
 * pass refuses it here. For such an account, a bundle fetch that answers
 * NOT_FOUND removes the device record. Each other device that the record
 * still holds gets a message in the same repair when it has a session or a
 * bundle. An account left with no device record gets one list read.
 *
 * @returns The answers of the last pass and the messages that it posted
 * @throws {DeviceSetReconciliationError} when the phase ends unresolved
 */
async function runDeclaredPhase<T>(
host: ServiceCipherHost,
run: DeclaredPhaseRun<T>
): Promise<{ values: T[]; messages: StoredOutgoingDeviceMessage[] }> {
  // A declared post never names the sender device, so a send to the own
  // account posts only to the other own devices.
  const postable = (list: readonly StoredOutgoingDeviceMessage[]) =>
    list.filter(
      (message) =>
        message.recipientUserId !== host.userId || message.recipientDeviceId !== host.deviceId
    );
  let messages = postable(run.messages);
  let unposted: DeviceSetDevice[] = [...(run.bundleMissing ?? [])];
  // The devices that the phase has no transcript for. Each pass declares
  // them beside the posts of their account, so the relay accepts the
  // other copies of the account.
  const uncopied = new Map<string, DeviceSetDevice>(
    (run.uncopied ?? []).map((device) => [declaredDeviceKey(device), device])
  );
  // The accounts that the last pass refused here, because they had no post.
  let unpostedAccounts = new Set<string>();
  const posts = await runDeviceSetPhase<T>({
    phase: run.phase,
    clientMessageId: run.clientMessageId,
    restarts: run.restarts,
    pass: async () => {
      const declared = new Map<string, number[]>();
      for (const message of messages) {
        const deviceIds = declared.get(message.recipientUserId) ?? [];
        deviceIds.push(message.recipientDeviceId);
        declared.set(message.recipientUserId, deviceIds);
      }
      for (const device of uncopied.values()) declared.get(device.userId)?.push(device.deviceId);
      for (const deviceIds of declared.values()) deviceIds.sort((a, b) => a - b);
      // An account whose devices all lack a bundle has no post to refuse.
      // It is refused here as missing those devices, so the pass counts.
      const refusedHere = new Map<string, number[]>();
      for (const device of unposted) {
        if (declared.has(device.userId)) continue;
        refusedHere.set(device.userId, [...(refusedHere.get(device.userId) ?? []), device.deviceId]);
      }
      unpostedAccounts = new Set(refusedHere.keys());
      if (messages.length === 0 && refusedHere.size === 0 && run.requirePostTo !== undefined) {
        throw new EncryptionError(
          'The send has no device to post to',
          EncryptionErrorCode.SESSION_NOT_FOUND,
          { recipientUserId: run.requirePostTo }
        );
      }
      const posted = await host.fanOut.all(
        messages,
        async (message): Promise<DeviceSetPost<T>> => {
          const device = {
            userId: message.recipientUserId,
            deviceId: message.recipientDeviceId,
          };
          try {
            const value = await run.post(message, declared.get(message.recipientUserId)!);
            return { device, outcome: { ok: true, value } };
          } catch (error) {
            return { device, outcome: { ok: false, error } };
          }
        },
        run.stopSignal
      );
      const refused = [...refusedHere].map(
        ([userId, missingDeviceIds]): DeviceSetPost<T> => ({
          device: { userId, deviceId: missingDeviceIds[0]! },
          outcome: {
            ok: false,
            error: markDeviceSetRefusal(new Error('No device of the account has a session'), {
              kind: 'mismatch',
              accounts: [{ userId, missingDeviceIds, extraDeviceIds: [] }],
            }),
          },
        })
      );
      return [...posted, ...refused];
    },
    repair: async (repairs, restarts) => {
      const sessions = run.sessions;
      if (!sessions) {
        throw new EncryptionError(
          'Session establishment is not configured',
          EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED,
          { recipientUserId: repairs[0]?.userId ?? '' }
        );
      }
      const removed: DeviceSetDevice[] = [];
      const added: StoredOutgoingDeviceMessage[] = [];
      const bundleMissing: DeviceSetDevice[] = [];
      const untranscribed: DeviceSetDevice[] = [];
      const posted = new Map(
        messages.map((message) => [
          declaredDeviceKey({
            userId: message.recipientUserId,
            deviceId: message.recipientDeviceId,
          }),
          message.recipientRegistrationId,
        ])
      );
      for (const repair of repairs) {
        await host.inRepairTurn(repair.userId, async () => {
          const repaired = await repairRefusedDevices(host, sessions, repair, {
            phase: run.phase,
            stopSignal: run.stopSignal,
            postedRegistration: (device) => posted.get(declaredDeviceKey(device)),
            unposted: unpostedAccounts.has(repair.userId),
            ...(run.forget && { forget: run.forget }),
          });
          removed.push(...repaired.removed);
          bundleMissing.push(...repaired.bundleMissing);
          for (const device of repaired.ready) {
            const message = await run.encrypt(device);
            if (message === 'no-transcript') {
              untranscribed.push(device);
            } else if (message) {
              added.push(message);
            } else {
              bundleMissing.push(device);
            }
          }
        });
      }
      // A removed device leaves the declaration. A stale device that has
      // no transcript is removed, so its stored copy leaves the intent, and
      // it is declared again here.
      for (const device of removed) uncopied.delete(declaredDeviceKey(device));
      for (const device of untranscribed) uncopied.set(declaredDeviceKey(device), device);
      if (run.intentId !== undefined) {
        const intent = await repairOutgoingDeviceSet(host.storage, run.intentId, {
          phase: run.phase,
          restarts,
          removed,
          bundleMissing,
          ...(run.phase === 'recipient' ? { deviceMessages: added } : { syncMessages: added }),
        });
        // The store wrote `repairedFor` on each added device, and
        // `repaired` on a device that the repair also removed. The hook
        // takes the entry before the next pass posts the device.
        for (const message of added) {
          const [destination] = sendDestinations(run.intentId, [message]);
          const entry =
            intent.destinationProgress?.[
              outgoingDestinationProgressKey(destination!.postMessageId, destination!.device)
            ];
          if (entry) run.repaired?.(destination!.device, entry);
        }
        messages = postable(
          run.phase === 'recipient' ? intent.deviceMessages : intent.syncMessages
        );
      } else {
        const gone = new Set(removed.map(declaredDeviceKey));
        messages = [
          ...messages.filter(
            (message) =>
              !gone.has(
                declaredDeviceKey({
                  userId: message.recipientUserId,
                  deviceId: message.recipientDeviceId,
                })
              )
          ),
          ...added,
        ];
      }
      unposted = bundleMissing;
      return { bundleMissing };
    },
    unresolve: async (unresolved) => {
      if (run.intentId === undefined) return undefined;
      const end =
        run.phase === 'recipient' && run.evidence
          ? await host.unresolvedRecipientEnd(run.intentId, run.evidence, unresolved)
          : undefined;
      const stored = await markOutgoingDeviceSetUnresolved(
        host.storage,
        run.intentId,
        storedDeviceSetUnresolved(unresolved),
        end
      );
      return stored.result ? undefined : stored.outcome;
    },
    wait: (milliseconds) => waitUnlessStopped(milliseconds, run.stopSignal),
    logFailure: (device, error) => {
      host.logger.warn('A device post of a send failed', {
        category: 'E2EE',
        error: error as Error,
        data: { phase: run.phase, recipientUserId: device.userId, deviceId: device.deviceId },
      });
    },
  });
  return {
    values: posts.flatMap((post) => (post.outcome.ok ? [post.outcome.value] : [])),
    messages,
  };
}

/**
 * Repair the devices of one account that a refusal names. The caller runs
 * it in the repair turn of the account. An extra device loses its session,
 * its handoff rows, and its record. A stale device gets a new session,
 * unless its current session already has a registration other than the
 * one that the refused post named. A missing device gets a session.
 *
 * Only a listed device with no prekey bundle is bundle-missing, and the
 * loop waits for it. Any other failure to start a session, such as an
 * identity that the store does not trust, ends the send with its error.
 *
 * An unposted account is one that the pass refused here, because each of
 * its stored devices lacked a bundle. The Relay answers NOT_FOUND for the
 * bundle of a device that it does not register, and for a registered
 * device that has no uploaded prekeys. Thus such a device of an unposted
 * account loses its record and leaves the send. The repair then starts a
 * session with each other device that the account record still holds. A
 * device that has a session already counts as started, so it gets a
 * message in the same repair turn. When the account holds no device
 * record, the repair reads its device list once and starts a session with
 * each listed device. A device with no bundle is bundle-missing again, and
 * the restart bound stops the loop.
 *
 * @returns The devices that leave the send, the refreshed or added devices
 *   that have a current session, and the devices that got no session
 * @throws The first error of a session start that failed for a reason other
 *   than a missing prekey bundle
 */
export async function repairRefusedDevices(
host: ServiceCipherHost,
sessions: SendSessionCallbacks,
  repair: DeviceSetAccountRepair,
  options: {
    phase: DeviceSetPhase;
    stopSignal: AbortSignal | undefined;
    /** The registration that the refused post named for a device. */
    postedRegistration(device: DeviceSetDevice): number | undefined;
    /** True when the pass refused the account here, because it had no post. */
    unposted: boolean;
    forget?(device: DeviceSetDevice): Promise<void>;
  }
): Promise<{
  removed: DeviceSetDevice[];
  ready: DeviceSetDevice[];
  bundleMissing: DeviceSetDevice[];
}> {
  const { userId } = repair;
  const removed: DeviceSetDevice[] = [];
  const ready: DeviceSetDevice[] = [];
  const bundleMissing: DeviceSetDevice[] = [];
  // The own devices that this repair sees for the first time.
  const firstSeen: number[] = [];
  const ownRecorded =
    userId === host.userId && host.ownDeviceListChanged
      ? new Set(unremovedDeviceIds(await host.sesameManager.getUserRecord(userId)))
      : undefined;
  /**
   * Start sessions with devices that have none. A missing bundle is not an
   * error. A started session clears the removed marker of its record, so
   * the next pass declares the device.
   *
   * @param unrecorded - True for devices that had no current record
   */
  const establish = async (
    deviceIds: readonly number[],
    unrecorded: boolean
  ): Promise<void> => {
    const result = await sessions.establishSessions(
      userId,
      deviceIds.map((deviceId) => ({ userId, deviceId }))
    );
    const failure = result.failedDeviceErrors[0];
    if (failure) throw failure.error;
    const established = new Set(result.establishedDevices);
    for (const deviceId of deviceIds) {
      if (established.has(deviceId)) {
        await host.sesameManager.relistDevice(userId, deviceId);
        ready.push({ userId, deviceId });
        if (unrecorded && userId === host.userId) firstSeen.push(deviceId);
      } else {
        bundleMissing.push({ userId, deviceId });
      }
    }
  };
  for (const deviceId of repair.extraDeviceIds) {
    const device = { userId, deviceId };
    await host.archiveDeviceSession(userId, deviceId, options.stopSignal);
    await host.sesameManager.removeDevice(userId, deviceId);
    await options.forget?.(device);
    removed.push(device);
  }
  for (const deviceId of repair.staleDeviceIds) {
    const device = { userId, deviceId };
    removed.push(device);
    await options.forget?.(device);
    // A repair earlier in the send can have refreshed the session already.
    const posted = options.postedRegistration(device);
    const current = await host.sesameManager.getRemoteRegistrationId(userId, deviceId);
    let refreshed = posted !== undefined && current !== undefined && current !== posted;
    if (!refreshed) {
      try {
        refreshed = await sessions.refreshStaleSession(userId, deviceId);
      } catch (error) {
        rethrowSignalProtocolRelayWorkStopped(error);
        host.logger.warn('Could not refresh the session of a stale device', {
          category: 'E2EE',
          error: error as Error,
          data: { phase: options.phase, recipientUserId: userId, deviceId },
        });
      }
    }
    if (refreshed) {
      ready.push(device);
    } else {
      // The refresh archived the stale session or found none. A second
      // start tells a missing bundle from a session start that failed.
      await establish([deviceId], false);
    }
  }
  if (repair.missingDeviceIds.length > 0) await establish(repair.missingDeviceIds, true);
  if (options.unposted && bundleMissing.length > 0) {
    for (const device of bundleMissing.splice(0)) {
      await host.sesameManager.removeDevice(userId, device.deviceId);
      await options.forget?.(device);
      removed.push(device);
    }
    const own = (deviceId: number) => userId === host.userId && deviceId === host.deviceId;
    const record = await host.sesameManager.getUserRecord(userId);
    const held = unremovedDeviceIds(record).filter((id) => !own(id));
    const handled = new Set(ready.map((device) => device.deviceId));
    const remainingIds = held.filter((id) => !handled.has(id));
    const signalProtocolRelay = host.signalProtocolRelay;
    if (remainingIds.length > 0) {
      await establish(remainingIds, false);
    } else if (signalProtocolRelay && held.length === 0) {
      const listed = await host.fanOut.request(
        () => signalProtocolRelay.getActiveDevices(userId),
        options.stopSignal
      );
      const deviceIds = listed
        .filter((device) => device.userId === userId && !own(device.deviceId))
        .map((device) => device.deviceId);
      if (deviceIds.length > 0) await establish(deviceIds, true);
    }
  }
  if (firstSeen.length > 0) host.ownDevicesFirstSeen?.(firstSeen);
  if (ownRecorded) {
    const now = new Set(unremovedDeviceIds(await host.sesameManager.getUserRecord(userId)));
    host.reportOwnDeviceListChange(
      firstSeen,
      [...ownRecorded].filter((deviceId) => !now.has(deviceId))
    );
  }
  return { removed, ready, bundleMissing };
}

/**
 * Mark a send result whose relay accepted a declared post without the
 * `deviceSetChecked` mark. The send is delivered, and a second post could
 * deliver it twice, so the result does not change. The client reports the
 * error once through `onRelayProtocolError`.
 */
export function markUncheckedDeclaredPosts<T extends object>(
host: ServiceCipherHost,
result: T,
  receipts: readonly DeclaredPostReceipt[],
  clientMessageId: string
): T {
  const error = uncheckedDeclaredPostError(host, receipts, clientMessageId);
  return error ? markSignalProtocolRelayProtocolError(result, error) : result;
}

/**
 * The protocol error of declared posts that the relay accepted without the
 * `deviceSetChecked` mark. The client logs one warning for it.
 */
function uncheckedDeclaredPostError(
host: ServiceCipherHost,
receipts: readonly DeclaredPostReceipt[],
  clientMessageId: string | undefined
): SignalProtocolRelayProtocolError | undefined {
  const error = uncheckedDeclaredPost(receipts, clientMessageId);
  if (error) {
    host.logger.warn('The Relay accepted a declared post without comparing its device set', {
      category: 'E2EE',
      data: { code: error.code, route: error.route },
    });
  }
  return error;
}

/**
 * Replay a stored direct send on a relay that compares device sets. A
 * later `send()` after a recipient-phase end throws the stored-end class
 * of its outcome and posts nothing. A completed send with a
 * pending sync phase posts only its sync messages. It first reads the own
 * device list when the send could not read it: the phase has no sync
 * message and stores no own device with no bundle. A stored device with no
 * bundle goes through the sync phase, which refuses it as missing and
 * retries it as the live run does. A send that is not terminal resumes
 * with its stored restart counts.
 */
export async function replayDeclaredDirectIntent(
host: ServiceCipherHost,
existing: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined,
  evidence: SendCallEvidence
): Promise<SendResult> {
  const intent = existing;
  const stored = outgoingMessageIntentResult(intent);
  if (!stored) {
    return sendDeclaredDirectIntent(host, intent, plaintextBytes, sessions, stopSignal, evidence);
  }
  if (!intent.syncPending) return stored;
  const { syncPending: _pending, ...result } = stored;
  let current = intent;
  if (
    current.syncMessages.length === 0 &&
    (current.deviceSetBundleMissing?.sync ?? []).length === 0
  ) {
    const added = await addDeclaredDirectSync(host, current, plaintextBytes, sessions, stopSignal);
    if (added.unread) return stored;
    current = added.intent;
    if (current.syncMessages.length === 0) {
      await completeOutgoingSyncPhase(host.storage, current.clientMessageId);
      return result;
    }
  }
  const sync = await finishDeclaredSync(host, 
    current,
    directSyncEncrypt(host, current, plaintextBytes),
    sessions,
    stopSignal,
    evidence.check,
    evidence
  );
  return markUncheckedDeclaredPosts(host, 
    sync.synced ? result : { ...result, syncPending: true as const },
    syncPostReceipts(sync.accepted),
    current.clientMessageId
  );
}

/**
 * Add the sync copies of a direct intent from one read of the own device
 * list. A failed read is logged and does not fail the send.
 *
 * @returns The intent, and true when the read failed
 */
async function addDeclaredDirectSync(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined
): Promise<{ intent: StoredOutgoingMessageIntent; unread: boolean }> {
  try {
    const listed = await host.readOwnDeviceList(sessions, stopSignal);
    const additions = await host.prepareDirectSyncMessages(
      intent,
      plaintextBytes,
      listed.map((device) => device.deviceId)
    );
    if (additions.length === 0) return { intent, unread: false };
    return {
      intent: await reconcileOutgoingSyncMessages(
        host.storage,
        intent.clientMessageId,
        [],
        additions
      ),
      unread: false,
    };
  } catch (error) {
    host.logger.warn('Could not read the own device list for the sync phase of a send', {
      category: 'E2EE',
      error: error as Error,
    });
    return { intent, unread: true };
  }
}

/**
 * Post a stored direct intent on a relay that compares device sets: the
 * recipient phase first, then the sync phase (§5.4, §5.6). The recipient
 * result is stored before the sync phase starts. A failed sync phase gives
 * `syncPending` and does not fail the send, and the intent keeps the sync
 * messages for a replay.
 */
export async function sendDeclaredDirectIntent(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array,
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined,
  evidence: SendCallEvidence
): Promise<SendResult> {
  const control = host.postingControl(evidence, { ...(stopSignal && { stopSignal }) });
  let sealedSender: ResolvedSealedSenderContext | null | undefined;
  let skippedRefusal = false;
  const recipient = await runDeclaredPhase<SignalProtocolRelayPostAcceptance | undefined>(host, {
    phase: 'recipient',
    clientMessageId: intent.clientMessageId,
    intentId: intent.clientMessageId,
    restarts: intent.deviceSetRestarts?.recipient ?? 0,
    messages: intent.deviceMessages,
    bundleMissing: intent.deviceSetBundleMissing?.recipient ?? [],
    ...(intent.recipientId !== host.userId && { requirePostTo: intent.recipientId }),
    // A device with a stored refusal for good stays declared, and is not
    // posted again.
    post: async (message, declaredDeviceIds) => {
      if (storedRefusal(intent, message)) {
        skippedRefusal = true;
        return undefined;
      }
      return host.postDirectDeviceMessage(
        intent,
        message,
        { ...control, declaredDeviceIds },
        evidence
      );
    },
    repaired: (device, entry) => evidence.refreshEntry(device, entry),
    evidence,
    encrypt: async (device) => {
      const message = await host.sesameManager.sendMessage(
        device.userId,
        device.deviceId,
        plaintextBytes,
        { clientTimestamp: intent.clientTimestamp, includeSyncMessages: false }
      );
      if (sealedSender === undefined) {
        sealedSender = await host.resolveStoredDirectSealedSender(intent);
      }
      return host.prepareStoredDirectDeviceMessage(message, sealedSender, intent.contentHint);
    },
    sessions,
    stopSignal,
  }).catch((error: unknown) => host.endOrRethrow(intent, evidence, error));
  if (skippedRefusal) await host.endRefusedReplay(intent, evidence);

  const accepted = recipient.values.filter((acceptance) => acceptance !== undefined);
  const first = sendResultAcceptance(accepted);
  const result = {
    clientMessageId: intent.clientMessageId,
    messageId: first?.messageId ?? `local-${intent.clientTimestamp}`,
    timestamp: first?.serverTimestamp ?? intent.clientTimestamp,
    recipientDeviceCount: recipient.messages.length,
    ...aggregateSignalProtocolRelayAcceptance(accepted),
  };

  // The sync phase runs when a recipient receipt sets needsSync or the
  // send holds an own device record. With needsSync and no own record,
  // the send reads the own list once. A RETRY_CONFLICT or
  // DELIVERY_ALREADY_ACCEPTED acceptance has no receipt, and the lost receipt can have set needsSync, so it also
  // starts the read. When that read fails, the sync phase stays pending
  // with no sync messages, and a replay reads it.
  let current =
    (await getOutgoingMessageIntent(host.storage, intent.clientMessageId)) ?? intent;
  let syncUnread = false;
  if (
    current.syncMessages.length === 0 &&
    accepted.some(
      (acceptance) => acceptance.needsSync === true || isConflictAcceptance(acceptance)
    )
  ) {
    const added = await addDeclaredDirectSync(host, current, plaintextBytes, sessions, stopSignal);
    current = added.intent;
    syncUnread = added.unread;
  }
  const syncPhase = current.syncMessages.length > 0;
  await completeOutgoingMessageIntent(host.storage, intent.clientMessageId, result, {
    syncPending: syncPhase || syncUnread,
  });
  const sync: DeclaredSyncOutcome = syncPhase
    ? await finishDeclaredSync(host, 
        current,
        directSyncEncrypt(host, current, plaintextBytes),
        sessions,
        stopSignal,
        evidence.check,
        evidence
      )
    : { synced: true, accepted: [] };
  const route = intent.transportMode === 'identified' ? 'identified-direct' : 'anonymous-direct';
  return markUncheckedDeclaredPosts(host, 
    {
      ...result,
      clientTimestamp: intent.clientTimestamp,
      ...((!sync.synced || syncUnread) && { syncPending: true as const }),
    },
    [
      ...accepted.map((acceptance): DeclaredPostReceipt => [acceptance, route]),
      ...syncPostReceipts(sync.accepted),
    ],
    intent.clientMessageId
  );
}

/** Encrypt the sync copy of a direct intent again for one own device. */
function directSyncEncrypt(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  plaintextBytes: Uint8Array
): (device: DeviceSetDevice) => Promise<StoredOutgoingDeviceMessage | undefined> {
  return async (device) =>
    (await host.prepareDirectSyncMessages(intent, plaintextBytes, [device.deviceId]))[0];
}

/**
 * Run the declared sync phase of a completed intent. The phase has its own
 * restart count. A failure or an unresolved end is logged and leaves the
 * phase pending. The outcome keeps the receipt of each accepted sync post,
 * also when the phase fails, so the send reports a receipt without the
 * `deviceSetChecked` mark. A direct send passes its posting deadline
 * check, so no sync post starts at or after the deadline. It also passes
 * the evidence of its call: the outbox then stores the progress of each
 * sync copy, and the phase does not post a copy that the Relay accepted.
 */
export async function finishDeclaredSync(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  encrypt: (device: DeviceSetDevice) => Promise<SyncCopyRebuild>,
  sessions: SendSessionCallbacks | undefined,
  stopSignal: AbortSignal | undefined,
  beforeRequest?: () => Promise<void>,
  evidence?: SendCallEvidence
): Promise<DeclaredSyncOutcome> {
  const signalProtocolRelay = host.signalProtocolRelay!;
  const control: DevicePostControl = {
    ...(stopSignal && { stopSignal }),
    ...(beforeRequest && { beforeRequest }),
  };
  const accepted: SignalProtocolRelayPostAcceptance[] = [];
  try {
    await runDeclaredPhase<void>(host, {
      phase: 'sync',
      clientMessageId: intent.clientMessageId,
      intentId: intent.clientMessageId,
      restarts: intent.deviceSetRestarts?.sync ?? 0,
      messages: intent.syncMessages,
      bundleMissing: intent.deviceSetBundleMissing?.sync ?? [],
      post: async (message, declaredDeviceIds) => {
        const copy: DevicePostControl = { ...control, declaredDeviceIds };
        if (!evidence) {
          accepted.push(await host.postSyncCopy(signalProtocolRelay, message, copy));
          return;
        }
        const acceptance = await evidence.postSync(
          syncDestination(intent.clientMessageId, message),
          beforeRequest ?? (async () => {}),
          (gate) =>
            host.postSyncCopy(signalProtocolRelay, message, {
              ...copy,
              beforeRequest: gate(message.clientMessageId),
            })
        );
        if (acceptance) accepted.push(acceptance);
      },
      encrypt,
      sessions,
      stopSignal,
    });
    await completeOutgoingSyncPhase(host.storage, intent.clientMessageId);
    return { synced: true, accepted };
  } catch (error) {
    host.logger.warn('The sync phase of a send did not complete', {
      category: 'E2EE',
      error: error as Error,
      data: { phase: 'sync' },
    });
    return { synced: false, accepted };
  }
}

/**
 * Post a sync payload to the own devices that this device holds records
 * for, on a relay that compares device sets. The posts share one operation
 * ID, so a restart posts the stored bytes of an accepted device again
 * under the same ID. With no own device record, nothing is posted. A sync
 * payload has no send result, so the reporter gives the protocol error of
 * an accepted post without the `deviceSetChecked` mark to the app.
 *
 * A target with device IDs posts only to those devices, and each pass
 * declares the other own devices beside the posts. A target that reads
 * the own list without a record reads it once when this device holds no
 * own device record.
 *
 * @returns Each own device whose copy the relay accepted, with the
 *   registration that the accepted copy named
 * @throws {DeviceSetReconciliationError} when the phase ends unresolved.
 *   The `accepted` list of the target holds the devices whose copy the
 *   relay accepted before the failure.
 */
export async function sendDeclaredSyncPayload(
host: ServiceCipherHost,
payloadBytes: Uint8Array,
  timestamp: number,
  target?: SyncPayloadTarget
): Promise<GroupKeySyncDevice[]> {
  const signalProtocolRelay = host.signalProtocolRelay!;
  let ownDevices = await host.localOwnDevices();
  if (ownDevices.length === 0 && target?.readOwnListWithoutRecord) {
    await host.readOwnDeviceList(host.sessionCallbacks, target.stopSignal);
    ownDevices = await host.localOwnDevices();
  }
  const targeted = (deviceId: number) => target?.deviceIds?.includes(deviceId) ?? true;
  const targets = ownDevices.filter((device) => targeted(device.deviceId));
  if (targets.length === 0) return [];
  const copies = await host.sesameManager.sendToLocalOtherDevices(payloadBytes, {
    clientTimestamp: timestamp,
    includeSyncMessages: false,
    listedDeviceIds: targets.map((device) => device.deviceId),
  });
  if (copies.length === 0) return [];
  const operationId = await CryptoUtils.generateUuidV4();
  const prepare = (message: SesameMessage) =>
    host.prepareStoredSyncMessage(message, syncMessageId(operationId, message));
  const accepted: SignalProtocolRelayPostAcceptance[] = [];
  // The last accepted copy of each device.
  const delivered = new Map<number, StoredOutgoingDeviceMessage>();
  try {
    await runDeclaredPhase<void>(host, {
      phase: 'sync',
      clientMessageId: operationId,
      restarts: 0,
      messages: await Promise.all(copies.map(prepare)),
      uncopied: ownDevices.filter((device) => !targeted(device.deviceId)),
      post: async (message, declaredDeviceIds) => {
        const control = {
          declaredDeviceIds,
          ...(target?.stopSignal && { stopSignal: target.stopSignal }),
          ...(target?.checkCopy && { checkCopy: target.checkCopy }),
        };
        accepted.push(await host.postSyncCopy(signalProtocolRelay, message, control));
        delivered.set(message.recipientDeviceId, message);
        target?.accepted?.push(...acceptedSyncDevices([message]));
        target?.acceptedDeviceIds?.push(message.recipientDeviceId);
      },
      encrypt: async (device) => {
        if (device.userId !== host.userId || !targeted(device.deviceId)) {
          return 'no-transcript';
        }
        const [message] = await host.sesameManager.sendToLocalOtherDevices(payloadBytes, {
          clientTimestamp: timestamp,
          includeSyncMessages: false,
          listedDeviceIds: [device.deviceId],
        });
        return message && prepare(message);
      },
      sessions: host.sessionCallbacks,
      stopSignal: target?.stopSignal,
    });
  } finally {
    // The payload is delivered to each accepted device, also when the
    // phase fails. The app knows no clientMessageId for the payload.
    const error = uncheckedDeclaredPostError(host, syncPostReceipts(accepted), undefined);
    if (error) await host.signalRelayProtocolErrorReporter?.(error);
  }
  return acceptedSyncDevices([...delivered.values()]);
}
