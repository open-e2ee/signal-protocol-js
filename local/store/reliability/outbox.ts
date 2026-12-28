/**
 * Exact-ciphertext outgoing message intent mutations, device-set repairs,
 * destination progress, manual resends, completion, and open-intent listing.
 */

import { casUpdateMetadataJson } from '../reliability-locks';
import {
  bucketKey,
  cloneReliabilityValue,
  dayFor,
  indexRecord,
  manifestKey,
  OUTBOX_PREFIX,
  parseJson,
  pruneExpiredBuckets,
  recordKey,
  RELIABILITY_RECORD_TTL_MS,
  serializeMutation,
  unindexRecord,
  type ReliabilityMetadataStore,
} from './ledger';
import { isOpenManualResend, manualResendMessageId, outgoingDestinationProgressKey, outgoingDeviceKey, outgoingIntentEndReport, outgoingIntentRetainedFrom, outgoingManualResends, stampOutgoingDeadline, withOutgoingMessageIntentLock, type OutgoingGroupDevice, type StoredDestinationProgress, type StoredDeviceSetUnresolved, type StoredGroupSharedMessage, type StoredManualResend, type StoredOutgoingDeviceMessage, type StoredOutgoingMessageIntent } from './outbox-types';

import { indexSentTimestamp } from './timestamps';

/**
 * Keep an intent of an expired outbox bucket that a manual resend retains,
 * and index it under the day of `outgoingIntentRetainedFrom`. The bucket and
 * the manifest are written before the expired bucket is deleted, so a stop
 * leaves the intent in a bucket.
 *
 * @returns True when the intent is kept.
 */
async function keepOutgoingIntent(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  now: number,
  manifest: Set<number>
): Promise<boolean> {
  const record = parseJson<StoredOutgoingMessageIntent | null>(
    await store.getMetadata(recordKey('outbox', clientMessageId)),
    null
  );
  if (!record) return false;
  const retainedFrom = outgoingIntentRetainedFrom(record);
  if (retainedFrom < now - RELIABILITY_RECORD_TTL_MS) return false;
  const day = dayFor(retainedFrom);
  const dayKey = bucketKey('outbox', day);
  await casUpdateMetadataJson<string[]>(store, dayKey, [], (ids) =>
    ids.includes(clientMessageId) ? { value: ids, changed: false } : { value: [...ids, clientMessageId], changed: true }
  );
  if (!manifest.has(day)) {
    manifest.add(day);
    await casUpdateMetadataJson<number[]>(store, manifestKey('outbox'), [], (days) =>
      days.includes(day) ? { value: days, changed: false } : { value: [...days, day].sort((a, b) => a - b), changed: true }
    );
  }
  return true;
}

function pruneOutboxBuckets(
  store: ReliabilityMetadataStore,
  now: number
): Promise<number[]> {
  return pruneExpiredBuckets(store, 'outbox', now, (id, manifest) =>
    keepOutgoingIntent(store, id, now, manifest)
  );
}

function sameIntent(a: StoredOutgoingMessageIntent, b: StoredOutgoingMessageIntent): boolean {
  const sameLogicalIntent =
    a.clientMessageId === b.clientMessageId &&
    a.kind === b.kind &&
    a.recipientId === b.recipientId &&
    a.plaintextDigest === b.plaintextDigest &&
    a.clientTimestamp === b.clientTimestamp &&
    a.transportMode === b.transportMode &&
    a.contentHint === b.contentHint;
  if (!sameLogicalIntent || a.result) return sameLogicalIntent;
  return (
    a.reconcilePending === b.reconcilePending &&
    JSON.stringify(a.sealedSenderAuth) === JSON.stringify(b.sealedSenderAuth) &&
    JSON.stringify(a.preMessages) === JSON.stringify(b.preMessages) &&
    JSON.stringify(a.deviceMessages) === JSON.stringify(b.deviceMessages) &&
    JSON.stringify(a.syncMessages) === JSON.stringify(b.syncMessages) &&
    JSON.stringify(a.groupMemberUserIds) === JSON.stringify(b.groupMemberUserIds) &&
    a.groupRecipientDeviceCount === b.groupRecipientDeviceCount &&
    a.groupCiphertext === b.groupCiphertext &&
    a.groupSenderKeyDistributionId === b.groupSenderKeyDistributionId &&
    JSON.stringify(a.groupSharedMessage) === JSON.stringify(b.groupSharedMessage)
  );
}

/** A change of the device set of a group intent. */
export interface OutgoingGroupDeviceSetChange {
  /** The devices whose pre-messages, device messages, and sync messages leave the intent. */
  removed: readonly OutgoingGroupDevice[];
  preMessages: readonly StoredOutgoingDeviceMessage[];
  deviceMessages: readonly StoredOutgoingDeviceMessage[];
  syncMessages: readonly StoredOutgoingDeviceMessage[];
  /**
   * The sealed shared body that replaces the stored body, or null when the
   * send no longer has a shared body. Absent when the body does not change.
   */
  groupSharedMessage?: StoredGroupSharedMessage | null;
}

/**
 * Apply a change of the device set to a group intent in one write. Each
 * removed device first loses all of its messages. Then each new message is
 * appended to its list. A new message for a device that still has a message
 * in the same list must be equal to it, and is not appended again. The same
 * write replaces or removes the shared body when the change names one.
 *
 * A device whose pre-message or device message the change appends after it
 * removed that device gets `repaired` and `repairedFor` on its progress
 * entry. The write creates the entry when none exists. A device that the
 * change appends without a removal gets no mark.
 */
export async function reconcileOutgoingGroupDeviceSet(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  change: OutgoingGroupDeviceSetChange
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || existing.kind !== 'group' || existing.result) {
      throw new Error('Cannot change the devices of a missing or completed group outbox intent');
    }

    const removed = new Set(change.removed.map(outgoingDeviceKey));
    const kept = (messages: readonly StoredOutgoingDeviceMessage[]) =>
      messages.filter((message) => !removed.has(outgoingMessageDeviceKey(message)));
    const preMessages = appendOutgoingDeviceMessages(
      kept(existing.preMessages ?? []),
      change.preMessages
    );
    existing.deviceMessages = appendOutgoingDeviceMessages(
      kept(existing.deviceMessages),
      change.deviceMessages
    );
    existing.syncMessages = appendOutgoingDeviceMessages(
      kept(existing.syncMessages),
      change.syncMessages
    );
    if (preMessages.length > 0) existing.preMessages = preMessages;
    else delete existing.preMessages;
    applyGroupSharedMessage(existing, change.groupSharedMessage);
    for (const message of [...change.preMessages, ...change.deviceMessages]) {
      if (removed.has(outgoingMessageDeviceKey(message))) {
        markOutgoingDestinationRepaired(existing, 'recipient', message, 'stale-device', true);
      }
    }

    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    return cloneReliabilityValue(existing);
  });
}

/**
 * Replace the shared body of a group intent, or remove it with null. An
 * absent body leaves the stored body.
 */
function applyGroupSharedMessage(
  intent: StoredOutgoingMessageIntent,
  groupSharedMessage: StoredGroupSharedMessage | null | undefined
): void {
  if (groupSharedMessage === null) delete intent.groupSharedMessage;
  else if (groupSharedMessage) {
    intent.groupSharedMessage = cloneReliabilityValue(groupSharedMessage);
  }
}

/** A repair of the device set of one phase of a declared send. */
export interface OutgoingDeviceSetRepair {
  phase: 'recipient' | 'sync';
  /** The restart count after this repair. It is one more than the stored count. */
  restarts: number;
  /** The devices whose pre-messages, device messages, and sync messages leave the intent. */
  removed: readonly OutgoingGroupDevice[];
  /**
   * The listed devices of the phase that had no prekey bundle at this
   * repair. They replace the stored bundle-missing devices of the phase.
   */
  bundleMissing?: readonly OutgoingGroupDevice[];
  preMessages?: readonly StoredOutgoingDeviceMessage[];
  deviceMessages?: readonly StoredOutgoingDeviceMessage[];
  syncMessages?: readonly StoredOutgoingDeviceMessage[];
  /**
   * The sealed shared body that replaces the refused body of a group send,
   * or null when no member of the send remains in a shared body.
   */
  groupSharedMessage?: StoredGroupSharedMessage | null;
}

/**
 * Commit the repair of a declared send phase and its restart count in one
 * write. Each removed device first loses all of its messages. Then each new
 * message is appended to its list, and the progress entry of its device
 * gets `repairedFor`. The entry of a device that the repair also removed
 * gets `repaired`, because the repair replaced its message. The entry of an
 * added device does not. A completed intent takes a repair only of its
 * pending sync phase, and a terminal intent takes none.
 *
 * @returns The stored intent, with the progress entry of each appended device
 */
export async function repairOutgoingDeviceSet(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  repair: OutgoingDeviceSetRepair
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || (existing.result && !(repair.phase === 'sync' && existing.syncPending))) {
      throw new Error('Cannot repair the device set of a missing or completed outbox intent');
    }
    if (existing.deviceSetUnresolved) {
      throw new Error('Cannot repair the device set of a terminal outbox intent');
    }
    const restarts = existing.deviceSetRestarts?.[repair.phase] ?? 0;
    if (repair.restarts !== restarts + 1) {
      throw new Error('Cannot repair the device set of an outbox intent from a different restart');
    }

    const removed = new Set(repair.removed.map(outgoingDeviceKey));
    const kept = (messages: readonly StoredOutgoingDeviceMessage[]) =>
      messages.filter((message) => !removed.has(outgoingMessageDeviceKey(message)));
    const preMessages = appendOutgoingDeviceMessages(
      kept(existing.preMessages ?? []),
      repair.preMessages ?? []
    );
    existing.deviceMessages = appendOutgoingDeviceMessages(
      kept(existing.deviceMessages),
      repair.deviceMessages ?? []
    );
    existing.syncMessages = appendOutgoingDeviceMessages(
      kept(existing.syncMessages),
      repair.syncMessages ?? [],
      'Cannot replace a persisted sync transmission'
    );
    if (preMessages.length > 0) existing.preMessages = preMessages;
    else delete existing.preMessages;
    const replaced = (message: StoredOutgoingDeviceMessage) =>
      removed.has(outgoingMessageDeviceKey(message));
    for (const message of [...(repair.preMessages ?? []), ...(repair.deviceMessages ?? [])]) {
      markOutgoingDestinationRepaired(existing, 'recipient', message, 'device-set', replaced(message));
    }
    for (const message of repair.syncMessages ?? []) {
      markOutgoingDestinationRepaired(existing, 'sync', message, 'device-set', replaced(message));
    }
    applyGroupSharedMessage(existing, repair.groupSharedMessage);
    existing.deviceSetRestarts = { ...existing.deviceSetRestarts, [repair.phase]: repair.restarts };
    const bundleMissing = (repair.bundleMissing ?? []).map((device) => ({
      userId: device.userId,
      deviceId: device.deviceId,
    }));
    const otherPhase = repair.phase === 'recipient' ? 'sync' : 'recipient';
    const otherMissing = existing.deviceSetBundleMissing?.[otherPhase];
    if (bundleMissing.length === 0 && !otherMissing) delete existing.deviceSetBundleMissing;
    else {
      existing.deviceSetBundleMissing = {
        ...(otherMissing && { [otherPhase]: otherMissing }),
        ...(bundleMissing.length > 0 && { [repair.phase]: bundleMissing }),
      };
    }

    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    return cloneReliabilityValue(existing);
  });
}

/**
 * Record that a phase of a declared send ended without reconciliation. The
 * restart counts stay. A recipient-phase end stores the send outcome. A
 * later `send()` with the same `clientMessageId` then throws the stored-end
 * class and posts nothing. A sync-phase end keeps the result, and a later
 * `send()` posts the sync phase again. `resendMessage` posts a new
 * operation.
 *
 * `end` is the class of the recipient phase at the end: its outcome and the
 * progress of each recipient destination, which replaces the stored entry
 * under its key. Only a recipient-phase end of an open intent writes it.
 */
export async function markOutgoingDeviceSetUnresolved(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  unresolved: StoredDeviceSetUnresolved,
  end?: {
    outcome: NonNullable<StoredOutgoingMessageIntent['outcome']>;
    destinationProgress: Record<string, StoredDestinationProgress>;
  }
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || (existing.result && !(unresolved.phase === 'sync' && existing.syncPending))) {
      throw new Error('Cannot end the device set of a missing or completed outbox intent');
    }
    existing.deviceSetUnresolved = cloneReliabilityValue(unresolved);
    // A sync-phase end keeps the result of the recipient phase, so it
    // writes no outcome beside it.
    const ends =
      unresolved.phase === 'recipient' &&
      end !== undefined &&
      !existing.result &&
      existing.outcome === undefined;
    const report = ends ? outgoingIntentEndReport(store, clientMessageId) : undefined;
    if (ends) {
      if (report?.driven && !existing.internal) existing.outcomeReportPending = true;
      existing.outcome = end.outcome;
      existing.destinationProgress = {
        ...existing.destinationProgress,
        ...cloneReliabilityValue(end.destinationProgress),
      };
    }
    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    if (report) report.ended = cloneReliabilityValue(existing);
    return cloneReliabilityValue(existing);
  });
}

/**
 * Complete the pending sync phase of a completed intent: remove its sync
 * messages, its restart counts, and its terminal record.
 */
export async function completeOutgoingSyncPhase(
  store: ReliabilityMetadataStore,
  clientMessageId: string
): Promise<void> {
  await serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing?.result) throw new Error('Cannot complete the sync phase of an open intent');
    delete existing.syncPending;
    delete existing.deviceSetRestarts;
    delete existing.deviceSetUnresolved;
    delete existing.deviceSetBundleMissing;
    existing.syncMessages = [];
    await store.setMetadata(key, JSON.stringify(existing));
  });
}

/**
 * The stored progress entry under this key, or a new `pending` entry with no
 * request. A new entry of an intent without `progressFromStart` starts
 * uncertain, because an earlier SDK can have posted the device.
 */
function outgoingDestinationProgressEntry(
  existing: StoredOutgoingMessageIntent,
  key: string,
  destination: Pick<StoredDestinationProgress, 'phase' | 'userId' | 'deviceId' | 'postMessageId'>
): StoredDestinationProgress {
  const progress = (existing.destinationProgress ??= {});
  const entry = (progress[key] ??= {
    phase: destination.phase,
    userId: destination.userId,
    deviceId: destination.deviceId,
    postMessageId: destination.postMessageId,
    state: 'pending',
    requests: 0,
    ...(!existing.progressFromStart && { uncertain: true as const }),
  });
  entry.postMessageId = destination.postMessageId;
  return entry;
}

/**
 * Mark the progress entry of a device that a repair gave a new message,
 * with the recovery that the repair ran and the ID of the new message. When
 * `replaced` is true, the repair replaced the message of the device, and the
 * entry also gets `repaired`. An earlier `repaired` mark stays.
 */
function markOutgoingDestinationRepaired(
  existing: StoredOutgoingMessageIntent,
  phase: StoredDestinationProgress['phase'],
  message: StoredOutgoingDeviceMessage,
  recovery: NonNullable<StoredDestinationProgress['repairedFor']>['recovery'],
  replaced: boolean
): void {
  const device = { userId: message.recipientUserId, deviceId: message.recipientDeviceId };
  const postMessageId = message.clientMessageId ?? existing.clientMessageId;
  const entry = outgoingDestinationProgressEntry(
    existing,
    outgoingDestinationProgressKey(postMessageId, device),
    { phase, ...device, postMessageId }
  );
  if (replaced) entry.repaired = true;
  entry.repairedFor = { recovery, postMessageId };
}

/**
 * True when a refusal of `entry` refuses its repair: the refused post is
 * the repaired message, and the kind of the refusal is the one that the
 * recovery of the repair answers. A stale-device repair answers
 * `STALE_DEVICE` and `device-rejection`, and a device-set repair answers
 * `device-set`. An entry with `repaired` and no stored recovery counts each
 * refusal. An entry with a stored recovery and no `repaired` mark (an added
 * device) reads the same rule.
 */
function refusesRepair(
  entry: StoredDestinationProgress,
  postMessageId: string,
  refusalCode: string | undefined
): boolean {
  const repair = entry.repairedFor;
  if (!repair) return entry.repaired === true;
  if (repair.postMessageId !== postMessageId) return false;
  return repair.recovery === 'device-set'
    ? refusalCode === 'device-set'
    : refusalCode === 'STALE_DEVICE' || refusalCode === 'device-rejection';
}

/** One request or one answer of one destination, as a progress write stores it. */
export type OutgoingDestinationProgressUpdate = Pick<
  StoredDestinationProgress,
  'phase' | 'userId' | 'deviceId' | 'postMessageId'
> &
  (
    | { readonly request: true }
    | ({
        readonly answer: 'accepted' | 'refused' | 'pending' | 'unknown';
        readonly repairSpent?: true;
      } & Pick<
        StoredDestinationProgress,
        'refusalCode' | 'messageId' | 'enqueuedAt' | 'expiresAt' | 'duplicate'
      >)
  );

/**
 * Merge one request or one answer into a progress entry, by the rules of
 * `recordOutgoingDestinationProgress`.
 */
function applyDestinationUpdate(
  entry: StoredDestinationProgress,
  update: OutgoingDestinationProgressUpdate
): void {
  if ('request' in update) {
    if (entry.state === 'posted') entry.uncertain = true;
    if (entry.state !== 'accepted') {
      entry.state = 'posted';
      delete entry.refusalCode;
    }
    entry.requests += 1;
    return;
  }
  if (entry.state === 'accepted') return;
  entry.state = update.answer;
  if (update.answer === 'unknown') entry.uncertain = true;
  if (update.answer !== 'refused') delete entry.refusalCode;
  if (update.answer === 'refused') {
    if (update.refusalCode === undefined) delete entry.refusalCode;
    else entry.refusalCode = update.refusalCode;
    if (update.repairSpent || refusesRepair(entry, update.postMessageId, update.refusalCode)) {
      entry.repairSpent = true;
    }
  }
  if (update.answer === 'accepted') {
    if (update.messageId !== undefined) entry.messageId = update.messageId;
    if (update.enqueuedAt !== undefined) entry.enqueuedAt = update.enqueuedAt;
    if (update.expiresAt !== undefined) entry.expiresAt = update.expiresAt;
    if (update.duplicate) entry.duplicate = true;
  }
}

/**
 * Record one request or one answer of one destination of an open intent,
 * and merge it into the entry under `key`.
 *
 * - Before each request, the entry becomes `posted` and its `requests` count
 *   grows by one. When the entry is already `posted`, an earlier request
 *   has no answer, so the entry becomes uncertain.
 * - After an answer, the entry takes the class of the answer. An uncertain
 *   answer sets `uncertain`. A refusal stores its code. A refusal that
 *   refuses the repair of the entry (`refusesRepair`) stores `repairSpent`.
 *   An `accepted` entry stays accepted.
 * - The refusal code belongs to the last answer, so a later request or a
 *   later answer that is not a refusal clears it. `repairSpent` stays: the
 *   refusal spent the repair, and a later answer does not give it back.
 *
 * The `uncertain` flag is never cleared. A completed or ended intent takes
 * no write, except a sync entry of a completed intent with `syncPending`.
 * The caller holds the intent lock, so this takes only the store mutation
 * order.
 *
 * @returns The stored entry, or undefined when nothing was written
 */
export async function recordOutgoingDestinationProgress(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  key: string,
  update: OutgoingDestinationProgressUpdate
): Promise<StoredDestinationProgress | undefined> {
  return serializeMutation(store, async () => {
    const intentKey = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(intentKey),
      null
    );
    if (!existing) {
      throw new Error('Cannot record the progress of a missing outgoing message intent');
    }
    const pendingSync = update.phase === 'sync' && existing.result && existing.syncPending;
    if ((existing.result || existing.outcome !== undefined) && !pendingSync) return undefined;

    const entry = outgoingDestinationProgressEntry(existing, key, update);
    applyDestinationUpdate(entry, update);
    stampOutgoingDeadline(existing);
    await store.setMetadata(intentKey, JSON.stringify(existing));
    return cloneReliabilityValue(entry);
  });
}

/**
 * Store a new manual resend on an ended intent. The caller holds the intent
 * lock. Only an intent with `outcome` and no `result` takes one, and only
 * when no earlier resend of it is open. The intent keeps its own fields. The
 * ledger indexes the intent again at the `createdAt` of the resend, as
 * `outgoingIntentRetainedFrom` gives it. The new bucket is written before
 * the intent leaves its old bucket, so a stop leaves it in a bucket, and a
 * prune of the old bucket keeps an intent that the resend retains.
 */
export async function addOutgoingManualResend(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  resend: StoredManualResend,
  now = Date.now()
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || existing.result || existing.outcome === undefined) {
      throw new Error('Only an ended outgoing message intent takes a manual resend');
    }
    const resends = outgoingManualResends(existing);
    if (resends.some(isOpenManualResend)) {
      throw new Error('An outgoing message intent has an open manual resend');
    }
    if (resend.manualMessageId !== manualResendMessageId(clientMessageId, resends.length + 1)) {
      throw new Error('A manual resend has the wrong message ID');
    }
    const retainedFrom = outgoingIntentRetainedFrom(existing);
    existing.manualResends = [...resends, cloneReliabilityValue(resend)];
    await store.setMetadata(key, JSON.stringify(existing));
    const indexTime = outgoingIntentRetainedFrom(existing);
    const retainedDays = await pruneOutboxBuckets(store, now);
    await indexRecord(store, 'outbox', clientMessageId, indexTime, retainedDays);
    if (dayFor(indexTime) !== dayFor(retainedFrom)) {
      await unindexRecord(store, 'outbox', clientMessageId, retainedFrom);
    }
    return cloneReliabilityValue(existing);
  });
}

/** The stored intent and the index of its manual resend, for a write under the store order. */
async function readManualResend(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  manualMessageId: string
): Promise<{ key: string; existing: StoredOutgoingMessageIntent; resend: StoredManualResend }> {
  const key = recordKey('outbox', clientMessageId);
  const existing = parseJson<StoredOutgoingMessageIntent | null>(await store.getMetadata(key), null);
  const resend = existing?.manualResends?.find(
    (candidate) => candidate.manualMessageId === manualMessageId
  );
  if (!existing || !resend) throw new Error('Cannot write a missing manual resend');
  return { key, existing, resend };
}

/**
 * Record one request or one answer of one destination of an open manual
 * resend, by the rules of `recordOutgoingDestinationProgress`. The resend
 * writes progress before each of its requests from its first write, so a
 * new entry starts with no uncertain request. An ended resend takes no
 * write.
 *
 * @returns The stored entry, or undefined when nothing was written
 */
export async function recordOutgoingManualResendProgress(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  manualMessageId: string,
  key: string,
  update: OutgoingDestinationProgressUpdate
): Promise<StoredDestinationProgress | undefined> {
  return serializeMutation(store, async () => {
    const read = await readManualResend(store, clientMessageId, manualMessageId);
    const { resend } = read;
    if (!isOpenManualResend(resend)) return undefined;
    const progress = (resend.destinationProgress ??= {});
    const entry = (progress[key] ??= {
      phase: update.phase,
      userId: update.userId,
      deviceId: update.deviceId,
      postMessageId: update.postMessageId,
      state: 'pending',
      requests: 0,
    });
    entry.postMessageId = update.postMessageId;
    applyDestinationUpdate(entry, update);
    await store.setMetadata(read.key, JSON.stringify(read.existing));
    return cloneReliabilityValue(entry);
  });
}

/**
 * End an open manual resend: with its Relay result when the Relay accepted
 * each of its destinations, else with its outcome. One write stores the end
 * and `outcomeReportedAt`, so the end is reported at most once. Each entry
 * of `destinationProgress` replaces the stored entry under its key.
 *
 * @returns The ended resend, or undefined when it had already ended
 */
export async function endOutgoingManualResend(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  manualMessageId: string,
  end:
    | { result: NonNullable<StoredOutgoingMessageIntent['result']> }
    | {
        outcome: NonNullable<StoredOutgoingMessageIntent['outcome']>;
        destinationProgress: Record<string, StoredDestinationProgress>;
      },
  at = Date.now()
): Promise<StoredManualResend | undefined> {
  return serializeMutation(store, async () => {
    const read = await readManualResend(store, clientMessageId, manualMessageId);
    const { resend } = read;
    if (!isOpenManualResend(resend)) return undefined;
    if ('result' in end) {
      resend.result = cloneReliabilityValue(end.result);
    } else {
      resend.outcome = end.outcome;
      resend.destinationProgress = {
        ...resend.destinationProgress,
        ...cloneReliabilityValue(end.destinationProgress),
      };
    }
    resend.outcomeReportedAt = at;
    await store.setMetadata(read.key, JSON.stringify(read.existing));
    return cloneReliabilityValue(resend);
  });
}

function outgoingMessageDeviceKey(message: StoredOutgoingDeviceMessage): string {
  return outgoingDeviceKey({
    userId: message.recipientUserId,
    deviceId: message.recipientDeviceId,
  });
}

/**
 * The messages with each new message appended once. A stored message of the
 * same device must be equal to the new message.
 */
function appendOutgoingDeviceMessages(
  messages: StoredOutgoingDeviceMessage[],
  additions: readonly StoredOutgoingDeviceMessage[],
  refusal = 'Cannot replace a persisted group transmission'
): StoredOutgoingDeviceMessage[] {
  for (const message of additions) {
    const prior = messages.find(
      (candidate) => outgoingMessageDeviceKey(candidate) === outgoingMessageDeviceKey(message)
    );
    if (prior) {
      if (JSON.stringify(prior) !== JSON.stringify(message)) {
        throw new Error(refusal);
      }
      continue;
    }
    messages.push(cloneReliabilityValue(message));
  }
  return messages;
}

/**
 * Remove the pre-messages that the relay accepted or that the send dropped
 * from a group intent, so a replay posts only the pre-messages that the relay
 * did not accept. Each device in `removedDevices` loses all of its messages
 * in the same write.
 */
export async function confirmOutgoingPreMessages(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  acceptedClientMessageIds: readonly string[],
  removedDevices: readonly OutgoingGroupDevice[] = []
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || existing.kind !== 'group' || existing.result) {
      throw new Error('Cannot confirm pre-messages of a missing or completed group outbox intent');
    }

    const accepted = new Set(acceptedClientMessageIds);
    const removed = new Set(removedDevices.map(outgoingDeviceKey));
    const kept = (messages: readonly StoredOutgoingDeviceMessage[]) =>
      messages.filter((message) => !removed.has(outgoingMessageDeviceKey(message)));
    const remaining = kept(existing.preMessages ?? []).filter(
      (message) => message.clientMessageId === undefined || !accepted.has(message.clientMessageId)
    );
    existing.deviceMessages = kept(existing.deviceMessages);
    existing.syncMessages = kept(existing.syncMessages);
    if (remaining.length > 0) existing.preMessages = remaining;
    else delete existing.preMessages;

    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    return cloneReliabilityValue(existing);
  });
}

/**
 * Replace stored pre-messages of a group intent in one write. Each
 * replacement keeps the target and the timestamp of the pre-message that it
 * replaces, and the stored pre-message must still equal the expected one. A
 * replacement under a new client message ID is a repair: its progress entry
 * gets `repaired`, and the write creates the entry when none exists. A
 * replacement under the same ID, such as the sealed form of the stored
 * pre-message, gets no mark.
 */
export async function replaceOutgoingGroupPreMessages(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  replacements: readonly {
    expected: StoredOutgoingDeviceMessage;
    replacement: StoredOutgoingDeviceMessage;
  }[]
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || existing.kind !== 'group' || existing.result) {
      throw new Error('Cannot replace pre-messages of a missing or completed group outbox intent');
    }

    const preMessages = existing.preMessages ?? [];
    for (const { expected, replacement } of replacements) {
      const index = preMessages.findIndex(
        (candidate) =>
          candidate.recipientUserId === expected.recipientUserId &&
          candidate.recipientDeviceId === expected.recipientDeviceId
      );
      if (index < 0 || JSON.stringify(preMessages[index]) !== JSON.stringify(expected)) {
        throw new Error('Cannot replace an unexpected group pre-message');
      }
      if (
        replacement.recipientUserId !== expected.recipientUserId ||
        replacement.recipientDeviceId !== expected.recipientDeviceId ||
        replacement.timestamp !== expected.timestamp
      ) {
        throw new Error('A group pre-message replacement cannot change its target or timestamp');
      }
      if (replacement.clientMessageId !== expected.clientMessageId) {
        markOutgoingDestinationRepaired(existing, 'recipient', replacement, 'stale-device', true);
      }
      preMessages[index] = cloneReliabilityValue(replacement);
    }

    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    return cloneReliabilityValue(existing);
  });
}

/**
 * Apply the recipient's device list to a direct intent in one write: remove
 * the messages of the devices that the list no longer shows, append a message
 * for each newly listed device, and clear the pending reconcile.
 */
export async function reconcileOutgoingDirectDeviceMessages(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  removedDeviceIds: readonly number[],
  messages: StoredOutgoingDeviceMessage[]
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || existing.kind !== 'direct' || existing.result) {
      throw new Error('Cannot reconcile a missing or completed direct outbox intent');
    }

    existing.deviceMessages = existing.deviceMessages.filter(
      (candidate) => !removedDeviceIds.includes(candidate.recipientDeviceId)
    );
    for (const message of messages) {
      if (message.recipientUserId !== existing.recipientId) {
        throw new Error('A direct outbox intent cannot address another recipient');
      }
      const prior = existing.deviceMessages.find(
        (candidate) => candidate.recipientDeviceId === message.recipientDeviceId
      );
      if (prior) {
        if (JSON.stringify(prior) !== JSON.stringify(message)) {
          throw new Error('Cannot replace a persisted direct transmission');
        }
        continue;
      }
      existing.deviceMessages.push(cloneReliabilityValue(message));
    }
    delete existing.reconcilePending;

    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    return cloneReliabilityValue(existing);
  });
}

/**
 * Change the sync copies of a direct or group intent in one write. The sync
 * copies of each removed own device leave the intent first. Then each new
 * sync copy is appended. A new copy for a device that still has a copy must
 * be equal to it, and is not appended again. A completed intent accepts the
 * change only while its sync phase is pending.
 */
export async function reconcileOutgoingSyncMessages(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  removedDeviceIds: readonly number[],
  additions: readonly StoredOutgoingDeviceMessage[]
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || (existing.result && !existing.syncPending)) {
      throw new Error('Cannot change the sync copies of a missing or completed outbox intent');
    }

    existing.syncMessages = appendOutgoingDeviceMessages(
      existing.syncMessages.filter(
        (message) => !removedDeviceIds.includes(message.recipientDeviceId)
      ),
      additions,
      'Cannot replace a persisted sync transmission'
    );
    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    return cloneReliabilityValue(existing);
  });
}

/**
 * Replace the stored message of one device of an open direct intent after a
 * session repair. The progress entry of the device gets the repair mark.
 *
 * @returns The stored intent, with the progress entry of the device
 */
export async function replaceOutgoingDirectDeviceMessage(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  expected: StoredOutgoingDeviceMessage,
  replacement: StoredOutgoingDeviceMessage
): Promise<StoredOutgoingMessageIntent> {
  return serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing || existing.kind !== 'direct' || existing.result) {
      throw new Error('Cannot repair a missing or completed direct outbox intent');
    }

    const index = existing.deviceMessages.findIndex(
      (candidate) =>
        candidate.recipientUserId === expected.recipientUserId &&
        candidate.recipientDeviceId === expected.recipientDeviceId
    );
    if (index < 0 || JSON.stringify(existing.deviceMessages[index]) !== JSON.stringify(expected)) {
      throw new Error('Cannot replace an unexpected direct outbox transmission');
    }
    if (
      replacement.recipientUserId !== expected.recipientUserId ||
      replacement.recipientDeviceId !== expected.recipientDeviceId ||
      replacement.timestamp !== expected.timestamp
    ) {
      throw new Error('A direct outbox repair cannot change its target or timestamp');
    }

    existing.deviceMessages[index] = cloneReliabilityValue(replacement);
    markOutgoingDestinationRepaired(existing, 'recipient', replacement, 'stale-device', true);
    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    return cloneReliabilityValue(existing);
  });
}

export async function storeOutgoingMessageIntent(
  store: ReliabilityMetadataStore,
  intent: StoredOutgoingMessageIntent,
  now = Date.now()
): Promise<void> {
  await serializeMutation(store, async () => {
    const retainedDays = await pruneOutboxBuckets(store, now);
    const key = recordKey('outbox', intent.clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    const retainedExisting =
      existing && outgoingIntentRetainedFrom(existing) >= now - RELIABILITY_RECORD_TTL_MS
        ? existing
        : null;
    if (retainedExisting && !sameIntent(retainedExisting, intent)) {
      throw new Error('A clientMessageId cannot identify two different encrypted sends');
    }
    if (!retainedExisting) {
      await indexSentTimestamp(store, intent, now, () =>
        store.setMetadata(key, JSON.stringify(intent))
      );
    } else {
      // A failed index write after the intent write leaves the retained
      // intent without its timestamp lookup. The same intent repairs only
      // that index, under the retained creation time.
      await indexSentTimestamp(store, retainedExisting, now);
    }
    await indexRecord(
      store,
      'outbox',
      intent.clientMessageId,
      outgoingIntentRetainedFrom(retainedExisting ?? intent),
      retainedDays
    );
  });
}

/**
 * Complete an outgoing intent with its Relay result. With `syncPending`,
 * the recipient phase completed and the sync phase did not: the intent keeps
 * its sync messages and the restart count of its sync phase, so a replay
 * posts only the sync messages. With `syncPending` and no sync messages, the
 * read of the own device list failed, and a replay reads it. The intent
 * keeps `destinationProgress`.
 */
export async function completeOutgoingMessageIntent(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  result: NonNullable<StoredOutgoingMessageIntent['result']>,
  options: { syncPending?: boolean } = {}
): Promise<void> {
  await serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing) throw new Error('Cannot complete a missing outgoing message intent');
    if (existing.result && JSON.stringify(existing.result) !== JSON.stringify(result)) {
      throw new Error('Cannot replace an outgoing message intent with a different Relay result');
    }
    const report = existing.result ? undefined : outgoingIntentEndReport(store, clientMessageId);
    if (report?.driven && !existing.internal) existing.outcomeReportPending = true;
    existing.result = cloneReliabilityValue(result);
    delete existing.reconcilePending;
    delete existing.preMessages;
    existing.deviceMessages = [];
    if (options.syncPending) {
      existing.syncPending = true;
      const sync = existing.deviceSetRestarts?.sync;
      if (sync === undefined) delete existing.deviceSetRestarts;
      else existing.deviceSetRestarts = { sync };
      if (existing.deviceSetUnresolved?.phase !== 'sync') delete existing.deviceSetUnresolved;
      const syncMissing = existing.deviceSetBundleMissing?.sync;
      if (syncMissing) existing.deviceSetBundleMissing = { sync: syncMissing };
      else delete existing.deviceSetBundleMissing;
    } else {
      existing.syncMessages = [];
      delete existing.syncPending;
      delete existing.deviceSetRestarts;
      delete existing.deviceSetUnresolved;
      delete existing.deviceSetBundleMissing;
    }
    delete existing.sealedSenderAuth;
    delete existing.groupCiphertext;
    delete existing.groupSenderKeyDistributionId;
    delete existing.groupSharedMessage;
    await store.setMetadata(key, JSON.stringify(existing));
    if (report) report.ended = cloneReliabilityValue(existing);
  });
}

/**
 * End an open intent at its posting deadline. It keeps the device messages
 * and every other field, and it stores the posting deadline. Each entry of
 * `destinationProgress` replaces the stored entry under its key, and each
 * other stored entry stays. A completed
 * intent keeps its `result`, which takes precedence, and this writes nothing.
 * An intent that ended with another outcome is refused.
 */
export async function endOutgoingMessageIntent(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  end: {
    outcome: NonNullable<StoredOutgoingMessageIntent['outcome']>;
    destinationProgress: Record<string, StoredDestinationProgress>;
  }
): Promise<void> {
  await serializeMutation(store, async () => {
    const key = recordKey('outbox', clientMessageId);
    const existing = parseJson<StoredOutgoingMessageIntent | null>(
      await store.getMetadata(key),
      null
    );
    if (!existing) throw new Error('Cannot end a missing outgoing message intent');
    if (existing.result) return;
    if (existing.outcome !== undefined && existing.outcome !== end.outcome) {
      throw new Error('Cannot end an outgoing message intent with a different outcome');
    }
    const report =
      existing.outcome === undefined ? outgoingIntentEndReport(store, clientMessageId) : undefined;
    if (report?.driven && !existing.internal) existing.outcomeReportPending = true;
    existing.outcome = end.outcome;
    existing.destinationProgress = {
      ...existing.destinationProgress,
      ...cloneReliabilityValue(end.destinationProgress),
    };
    stampOutgoingDeadline(existing);
    await store.setMetadata(key, JSON.stringify(existing));
    if (report) report.ended = cloneReliabilityValue(existing);
  });
}

/** The key prefix of the outgoing intent records. */
const OUTGOING_INTENT_RECORD_PREFIX = `${OUTBOX_PREFIX}:record:`;

/** The keys of one listing page of the outgoing intent records. */
const OUTGOING_INTENT_PAGE_SIZE = 100;

/** The intent of the record under `key`, or null for a value that is not an intent. */
function parseOutgoingIntentRecord(
  key: string,
  value: string | null
): StoredOutgoingMessageIntent | null {
  try {
    const clientMessageId = decodeURIComponent(key.slice(OUTGOING_INTENT_RECORD_PREFIX.length));
    const record = parseJson<Partial<StoredOutgoingMessageIntent> | null>(value, null);
    if (
      record === null ||
      typeof record !== 'object' ||
      (record.kind !== 'direct' && record.kind !== 'group') ||
      record.clientMessageId !== clientMessageId ||
      typeof record.recipientId !== 'string' ||
      typeof record.plaintextDigest !== 'string' ||
      !Number.isFinite(record.clientTimestamp) ||
      !Number.isFinite(record.createdAt) ||
      !Array.isArray(record.deviceMessages) ||
      !Array.isArray(record.syncMessages)
    ) {
      return null;
    }
    return record as StoredOutgoingMessageIntent;
  } catch {
    return null;
  }
}

/**
 * Every stored outgoing intent, in the key order of the store, or undefined
 * when the store does not implement `listMetadataKeys`. It skips a value
 * that is not an intent. It lists exactly the record prefix of the outbox,
 * so the bucket and manifest rows of the outbox stay out.
 */
async function scanOutgoingIntentRecords(
  store: ReliabilityMetadataStore
): Promise<StoredOutgoingMessageIntent[] | undefined> {
  if (typeof store.listMetadataKeys !== 'function') return undefined;
  const intents: StoredOutgoingMessageIntent[] = [];
  let after: string | undefined;
  for (;;) {
    const keys = await store.listMetadataKeys({
      prefix: OUTGOING_INTENT_RECORD_PREFIX,
      ...(after !== undefined && { after }),
      limit: OUTGOING_INTENT_PAGE_SIZE,
    });
    for (const key of keys) {
      if (!key.startsWith(OUTGOING_INTENT_RECORD_PREFIX)) continue;
      if (after !== undefined && key <= after) continue;
      const intent = parseOutgoingIntentRecord(key, await store.getMetadata(key));
      if (intent) intents.push(intent);
    }
    const last = keys[keys.length - 1];
    // A page that ends at or below `after` would list the same keys again.
    if (keys.length < OUTGOING_INTENT_PAGE_SIZE || (after !== undefined && last <= after)) {
      return intents;
    }
    after = last;
  }
}

/**
 * The outgoing intents that the SDK send driver acts on, or undefined when
 * the store does not implement `listMetadataKeys`. It returns each intent
 * whose `outgoingIntentRetainedFrom` is not older than
 * `RELIABILITY_RECORD_TTL_MS` and that is open (no
 * `result` and no `outcome`), holds `outcomeReportPending`, or holds a
 * manual resend with no `result` and no `outcome` of its own.
 */
export async function listOpenOutgoingIntents(
  store: ReliabilityMetadataStore,
  now = Date.now()
): Promise<StoredOutgoingMessageIntent[] | undefined> {
  const intents = await scanOutgoingIntentRecords(store);
  if (intents === undefined) return undefined;
  return intents.filter(
    (intent) =>
      outgoingIntentRetainedFrom(intent) >= now - RELIABILITY_RECORD_TTL_MS &&
      ((!intent.result && intent.outcome === undefined) ||
        intent.outcomeReportPending === true ||
        outgoingManualResends(intent).some(isOpenManualResend))
  );
}

/**
 * Clear `outcomeReportPending` on an intent and record the time of the
 * report. The SDK send driver calls it before it calls `onSendOutcome`, and
 * calls the hook only when it returns true. It reads the record again under
 * the intent lock, so of two drivers on one store, only one clears the mark.
 * It returns false, and writes nothing, for an intent without the field.
 */
export async function markOutgoingIntentReported(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  at = Date.now()
): Promise<boolean> {
  return withOutgoingMessageIntentLock(store, clientMessageId, () =>
    serializeMutation(store, async () => {
      const key = recordKey('outbox', clientMessageId);
      const existing = parseJson<StoredOutgoingMessageIntent | null>(
        await store.getMetadata(key),
        null
      );
      if (!existing?.outcomeReportPending) return false;
      delete existing.outcomeReportPending;
      existing.outcomeReportedAt = at;
      await store.setMetadata(key, JSON.stringify(existing));
      return true;
    })
  );
}

/**
 * Store the posting deadline on each open outgoing intent that an earlier
 * SDK stored without one. The deadline comes from the stored times, as
 * `outgoingMessageDeadlineAt` computes it, so the moved deadline is the one
 * that the intent already had. It writes no report field, so the SDK send
 * driver reports no end that an earlier SDK wrote. With a store that does
 * not implement `listMetadataKeys`, or with no open intent without a
 * deadline, it writes nothing. Such an intent then gets its deadline at its
 * next mutation write.
 */
export async function migrateOutgoingIntentRecords(
  store: ReliabilityMetadataStore,
  now = Date.now()
): Promise<void> {
  const intents = await listOpenOutgoingIntents(store, now);
  const unstamped = (intents ?? []).filter(
    (intent) => !intent.result && intent.outcome === undefined && intent.deadlineAt === undefined
  );
  if (unstamped.length === 0) return;
  await serializeMutation(store, async () => {
    for (const intent of unstamped) {
      const key = recordKey('outbox', intent.clientMessageId);
      const existing = parseOutgoingIntentRecord(key, await store.getMetadata(key));
      if (
        !existing ||
        existing.result ||
        existing.outcome !== undefined ||
        existing.deadlineAt !== undefined
      ) {
        continue;
      }
      stampOutgoingDeadline(existing);
      if (existing.deadlineAt === undefined) continue;
      await store.setMetadata(key, JSON.stringify(existing));
    }
  });
}
