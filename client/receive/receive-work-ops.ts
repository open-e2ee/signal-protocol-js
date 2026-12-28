import { extractGroupId } from '../../internal/groups';
import type { ReceiveWorkRecord, ReceiveWorkRecordBase } from '../../types/api';
import {
  completeReceiveRecord,
  withProcessedEnvelopeLock,
  writeProcessedEnvelopes,
  type ProcessedEnvelopeOutcome,
  type ReceiveCompletionWrite,
  type ReceivedMessageKey,
} from '../../local/store/reliability';
import { reportedReceiveWorkOrigin, sizedReceiveWork } from '../../local/store/receive-work';
import { reportDeliveryRecovered, reportReceiveDenial } from './delivery-error';
import { callHook, type ReceiveExpiredEvent } from '../contracts/event-hooks';
import { classifyGroupContent, groupOfContext } from '../groups/group-receive-authorization';
import { ReceiveHookTimeout } from './receive-hook-bound';
import type { SignalProtocolRelayDeliveryContext, SignalProtocolRelaySubscriptionCallbacks, SignalProtocolRelaySubscriptionState } from './receipt-accumulator';
import { rethrowSignalProtocolRelayWorkStopped } from '../signal-relay-wire/signal-relay-work';
import type { CommittedContent, CommittedSender, GroupContentDecision } from '../cipher/service-cipher';
import type { SignalProtocolClientContext } from '../contracts/types';

/**
 * A failed hook or receipt send of one record runs again after this time.
 * Signal drops or counts such failures. See "Failed hook" in the module
 * comment for the reason the queue retries until expiry.
 */
export const RECEIVE_RETRY_BACKOFF_MS = 30_000;


/**
 * After this many `onMessageDecrypted` attempts, a record no longer
 * holds back the later records of its conversation. One Signal client
 * has the same cap. See "Failed hook" in the module comment.
 */
export const RECEIVE_HOOK_ATTEMPT_CAP = 10;


/**
 * A `receipt-due` record sends its receipt only for this time after the
 * `dueAt` of its receipt-due stage: 1 day, the lifespan of the stored
 * receipt job of one Signal client. See "Receipt lifetime" in the module comment.
 */
export const RECEIPT_LIFESPAN_MS = 24 * 60 * 60 * 1000;


/** The longest delay that one timer can hold. */
export const MAX_TIMER_DELAY_MS = 2 ** 31 - 1;


/** The context of one queue pass. Its hooks call the app through the pass work. */
export interface ReceiveQueuePass {
  readonly ctx: SignalProtocolRelayDeliveryContext;
  readonly state: SignalProtocolRelaySubscriptionState;
  readonly callbacks: SignalProtocolRelaySubscriptionCallbacks;
}


/** The result of `processPendingReceives`. */
export interface ReceiveQueuePassResult {
  /** The records that the pass delivered, denied, expired, or completed. */
  readonly processed: number;
  /** The records that still wait for processing or for their receipt. */
  readonly remaining: number;
}


/** The step result of one record in one pass. */
export interface RecordStep {
  /** The time at which the record needs the next pass. */
  readonly next: number;
  /** True when the pass changed the record. */
  readonly processed: boolean;
}


export const WAIT = (next: number): RecordStep => ({ next, processed: false });

export const DONE: RecordStep = { next: Infinity, processed: true };


/** The time at which a `receipt-due` record stops sending its receipt. */
export const receiptEndsAt = (record: ReceiveWorkRecord): number => record.dueAt + RECEIPT_LIFESPAN_MS;


/** The result of one delivery of authorized content. */
export interface Delivery {
  /** True when the content owes a delivery receipt. */
  readonly owesReceipt: boolean;
  /** The key of the content that the hook took, when it has a timestamp. */
  readonly received?: ReceivedMessageKey;
}


/** Content that the hook did not take, or that owes nothing. */
export const NOT_DELIVERED: Delivery = { owesReceipt: false };


/** The application has not registered onMessageDecrypted yet. */
export class ReceiveHookMissing extends Error {
  constructor() {
    super('Register onMessageDecrypted before receiving Relay messages');
    this.name = 'ReceiveHookMissing';
  }
}


/** The conversation key of a group, from its raw or prefixed ID. */
export const groupConversation = (groupId: string): string => `group:${extractGroupId(groupId)}`;


/**
 * The conversation key of a record before the pass restores its content:
 * the group that the record stores, otherwise the sender account. See
 * "Order key" in the module comment.
 */
export function storedConversationOf(record: ReceiveWorkRecord): string {
  if (record.groupId !== undefined) return groupConversation(record.groupId);
  return `account:${record.senderUserId}`;
}


/**
 * The raw managed group of restored content before its group decision:
 * the group that the decision checks. Null for content of no managed group.
 */
export function managedGroupOf(content: CommittedContent): string | null {
  const claim = classifyGroupContent(
    content.messageType === 'sender_key' ? content.transportGroupId : null,
    content.inspected
  );
  if (!claim) return null;
  const group = groupOfContext(claim);
  // The decision denies content whose context names no valid group.
  return 'groupId' in group ? group.groupId : (claim.groupId ?? null);
}


/**
 * The group of restored content before its group decision: its managed
 * group, or for content of no managed group the group that the
 * application gets. Null for content of no group.
 */
export function groupOfContent(content: CommittedContent): string | null {
  const managed = managedGroupOf(content);
  if (managed !== null) return managed;
  return (
    content.transportGroupId ??
    (content.inspected.senderKeyDistributionOnly === false ? content.distributionGroupId : null)
  );
}


/**
 * The conversation key of restored content: the group of the record or of
 * the content, the destination of a sent transcript of this account,
 * otherwise the sender account. See "Order key" in the module comment.
 *
 * @param userId - The account of this client
 */
export function conversationOf(
  record: ReceiveWorkRecord,
  content: CommittedContent,
  userId: string
): string {
  if (record.groupId !== undefined) return groupConversation(record.groupId);
  const groupId = groupOfContent(content);
  if (groupId !== null) return groupConversation(groupId);
  const sync = content.inspected.sync;
  if (content.senderUserId === userId && sync?.type === 'sent') {
    // A direct transcript names its recipient. A group transcript names
    // its group as its conversation.
    if (sync.recipientUserId !== undefined) return `account:${sync.recipientUserId}`;
    if (sync.conversationId !== undefined) return groupConversation(sync.conversationId);
  }
  return `account:${content.senderUserId}`;
}


/**
 * Write a record of a group that waits behind an earlier record of its
 * group as a record that waits for an update of that group. The group
 * share of the admission then counts it, as it counts a record whose own
 * decision waits. The record keeps its `dueAt`, so it waits only for its
 * conversation. A record that waits already, or whose stored revision
 * changed, is not written.
 */
export async function waitForGroupUpdate(
  ctx: Pick<SignalProtocolClientContext, 'storage'>,
  record: ReceiveWorkRecord,
  groupId: string
): Promise<void> {
  if (record.stage !== 'decrypted' || record.blockedOn !== undefined) return;
  await ctx.storage.putReceiveWork(
    sizedReceiveWork({
      ...record,
      revision: record.revision + 1,
      blockedOn: 'group-update',
      groupId,
    }),
    record.revision
  );
}


/** The order key of a record: `(arrivalSeq, workId)`, as every store pages. */
export type ReceiveOrderKey = Pick<ReceiveWorkRecord, 'arrivalSeq' | 'workId'>;


/**
 * The conversations that a pass holds back, each with the order key of
 * the earliest record that held it back in the pass.
 */
export type BlockedConversations = Map<string, ReceiveOrderKey>;


/**
 * The records at the hook attempt cap that a pass runs: none, the records
 * that the hook did not get since the last start (`unoffered`), or all.
 */
export type CappedRetry = 'none' | 'unoffered' | 'all';


/**
 * Tell whether a pass runs a record at the hook attempt cap.
 *
 * @param offered - The records at the cap that the hook got since the last
 *   start
 */
export function retriesCap(
  record: ReceiveWorkRecord,
  cappedRetry: CappedRetry,
  offered: ReadonlySet<string>
): boolean {
  if ((record.hookAttempts ?? 0) < RECEIVE_HOOK_ATTEMPT_CAP) return false;
  return cappedRetry === 'all' || (cappedRetry === 'unoffered' && !offered.has(record.workId));
}


/** Tell whether one record sorts before another in the store order. */
export function sortsBefore(a: ReceiveOrderKey, b: ReceiveOrderKey): boolean {
  return a.arrivalSeq < b.arrivalSeq || (a.arrivalSeq === b.arrivalSeq && a.workId < b.workId);
}


/** Hold back a conversation for the later records of the pass. */
export function block(
  blocked: BlockedConversations,
  record: ReceiveWorkRecord,
  conversation: string
): void {
  const earliest = blocked.get(conversation);
  if (earliest === undefined || sortsBefore(record, earliest)) {
    blocked.set(conversation, { arrivalSeq: record.arrivalSeq, workId: record.workId });
  }
}


/**
 * Tell whether an earlier record of the same conversation holds back a
 * record. A record at the hook attempt cap runs after the page loop, so a
 * later record can hold back its conversation first. That later record
 * does not hold back the earlier record.
 */
export function isBlocked(
  blocked: BlockedConversations,
  record: ReceiveWorkRecord,
  conversation: string
): boolean {
  const earliest = blocked.get(conversation);
  return earliest !== undefined && sortsBefore(earliest, record);
}


/** The record fields without stage-specific plaintext, wait, received key, or hook attempts. */
export function withoutContent(record: ReceiveWorkRecord): ReceiveWorkRecordBase {
  const {
    stage: _stage,
    plaintext: _plaintext,
    blockedOn: _blockedOn,
    received: _received,
    hookAttempts: _hookAttempts,
    ...rest
  } = record;
  return rest;
}


/**
 * Complete one receive record (outcome 2, or a terminal outcome): delete it
 * and write the processed record of its envelope in one store step. A
 * completed resend also marks its failed envelope fulfilled and completed in
 * the same step, then runs `onDeliveryRecovered` through the completion gate. An
 * expired or denied resend never marks its failed envelope completed.
 *
 * @param received - The key of the content that the application got. The
 *   step records it, so a later copy with the same key is dropped. A
 *   receipt record carries its key, and the step records that key again. A
 *   receipt record that SDK 13.x wrote carries a key with four fields, and
 *   the step records it under its sender user and timestamp only.
 * @returns False, with nothing written, when the stored revision changed.
 */
export async function completeReceiveWork(
  ctx: Pick<SignalProtocolClientContext, 'storage' | 'hooks' | 'logger'>,
  record: ReceiveWorkRecord,
  outcome?: ProcessedEnvelopeOutcome,
  received?: ReceivedMessageKey
): Promise<boolean> {
  const writes: ReceiveCompletionWrite[] = [];
  if (record.envelopeId !== undefined) {
    writes.push({
      envelopeId: record.envelopeId,
      fingerprint: record.workId,
      ...(outcome !== undefined && { outcome }),
    });
  }
  const recovered = outcome === undefined ? record.failedEnvelopeId : undefined;
  // The application has the content, so outcome 1 holds too. A pass that
  // completes the record before a failed outcome-1 write runs again still
  // stops the retry scheduler and drops each later member.
  if (recovered !== undefined) {
    writes.push({ envelopeId: recovered, fulfilled: true, completed: true });
  }
  const receivedMessage = received ?? record.received;
  if (receivedMessage !== undefined) writes.push({ receivedMessage });
  const done = await completeReceiveRecord(ctx.storage, record.workId, record.revision, writes);
  if (!done || recovered === undefined) return done;
  await reportResendRecovered(ctx, recovered);
  return true;
}


/**
 * Run `onDeliveryRecovered` through the completion gate for the failed
 * envelope of a completed resend. A failure is logged, and the retry request
 * lifecycle runs the hook again through the gate.
 *
 * @param markCompleted - Write the fulfilled and completed facts of the
 *   failed envelope first. A record that moves to `receipt-due` uses it:
 *   the application has the content, and the record completes after its
 *   receipt.
 */
export async function reportResendRecovered(
  ctx: Pick<SignalProtocolClientContext, 'storage' | 'hooks' | 'logger'>,
  failedEnvelopeId: string,
  markCompleted = false
): Promise<void> {
  try {
    if (markCompleted) {
      await writeProcessedEnvelopes(ctx.storage, [
        { envelopeId: failedEnvelopeId, fulfilled: true, completed: true },
      ]);
    }
    await withProcessedEnvelopeLock(ctx.storage, failedEnvelopeId, () =>
      reportDeliveryRecovered(ctx.storage, ctx.hooks, failedEnvelopeId)
    );
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    // The receive hook bound logged its timeout.
    if (error instanceof ReceiveHookTimeout) return;
    ctx.logger.warn('The onDeliveryRecovered hook failed', {
      category: 'E2EE',
      data: {
        failedEnvelopeId,
        behavior: 'DELIVERY_RECOVERED_HOOK_FAILED',
        error: (error as Error).message,
      },
    });
  }
}


/**
 * Deny committed content: run `onDecryptionError`, then write the
 * processed `denied` record. With a receive record, the write is the
 * completion of the record. No receipt and no retry request go out.
 */
export async function denyReceiveWork(
  ctx: Pick<SignalProtocolClientContext, 'storage' | 'hooks' | 'logger'>,
  record: ReceiveWorkRecord | null,
  sender: CommittedSender & { readonly envelopeId?: string; readonly workId?: string },
  error: Error
): Promise<void> {
  ctx.logger.warn('Refusing received content', {
    category: 'E2EE',
    data: {
      messageId: sender.messageId,
      senderId: sender.senderUserId,
      behavior: 'RECEIVE_DENIED',
      error: error.message,
    },
  });
  await reportReceiveDenial(ctx.hooks, sender, error);
  if (record !== null) {
    await completeReceiveWork(ctx, record, 'denied');
  } else if (sender.envelopeId !== undefined) {
    await writeProcessedEnvelopes(ctx.storage, [
      {
        envelopeId: sender.envelopeId,
        ...(sender.workId !== undefined && { fingerprint: sender.workId }),
        outcome: 'denied',
      },
    ]);
  }
}


/**
 * Write a record whose group state must update first. The record waits
 * until its retry time, or until a fetch of its group completes.
 *
 * @returns The time of the next attempt. It is never after the expiry.
 */
export async function blockReceiveWork(
  ctx: Pick<SignalProtocolClientContext, 'storage' | 'logger'>,
  record: ReceiveWorkRecord,
  sender: CommittedSender,
  decision: Extract<GroupContentDecision, { kind: 'unavailable' }>,
  now: number,
  expiresAt: number
): Promise<number> {
  const dueAt = Math.min(now + Math.max(0, decision.error.retryAfterMs), expiresAt);
  ctx.logger.info('Group content waits for its group state', {
    category: 'E2EE',
    data: {
      messageId: sender.messageId,
      senderId: sender.senderUserId,
      behavior: 'GROUP_RECEIVE_UNAVAILABLE',
      reason: decision.error.reason,
    },
  });
  const { received: _received, ...rest } = record;
  await ctx.storage.putReceiveWork(
    sizedReceiveWork({
      ...rest,
      stage: 'decrypted',
      revision: record.revision + 1,
      blockedOn: 'group-update',
      groupId: decision.groupId,
      dueAt,
    }),
    record.revision
  );
  return dueAt;
}


/**
 * Move a helper record with authorized content to `awaiting-completion`.
 * The record then waits for `completeReceive` or for its expiry.
 *
 * @param groupId - The group of the authorized content, or null
 * @returns The written record, or null when the stored revision changed
 */
export async function awaitReceiveCompletion(
  ctx: Pick<SignalProtocolClientContext, 'storage'>,
  record: ReceiveWorkRecord,
  groupId: string | null,
  expiresAt: number
): Promise<ReceiveWorkRecord | null> {
  if (record.stage === 'awaiting-completion') return record;
  const { blockedOn: _blockedOn, received: _received, ...rest } = record;
  const awaiting = sizedReceiveWork({
    ...rest,
    revision: record.revision + 1,
    stage: 'awaiting-completion',
    dueAt: expiresAt,
    ...(groupId !== null && rest.groupId === undefined && { groupId }),
  });
  return (await ctx.storage.putReceiveWork(awaiting, record.revision)) ? awaiting : null;
}


/**
 * Expire one record: read it again, run `onReceiveExpired`, then write
 * `expired` and delete it. When another path completed the record or wrote
 * a new revision after the list of the pass and before this read, there is
 * no report and no write.
 * Signal drops expired content with no report. See "Expiry hook" in the
 * module comment.
 */
export async function expireReceiveWork(
  ctx: Pick<SignalProtocolClientContext, 'storage' | 'hooks' | 'logger'>,
  record: ReceiveWorkRecord
): Promise<void> {
  const current = await ctx.storage.getReceiveWork(record.workId);
  if (current === null || current.revision !== record.revision) return;
  const event: ReceiveExpiredEvent = {
    workId: record.workId,
    reason: 'max-age',
    receivedAt: record.receivedAt,
    stage: record.stage === 'awaiting-completion' ? 'awaiting-completion' : 'decrypted',
    origin: reportedReceiveWorkOrigin(record.origin),
    messageId: record.messageId,
    senderId: record.senderUserId,
    senderDeviceId: record.senderDeviceId,
    ...(record.groupId !== undefined && { groupId: record.groupId }),
    ...(record.failedEnvelopeId !== undefined && { failedEnvelopeId: record.failedEnvelopeId }),
  };
  await callHook(ctx.hooks, 'onReceiveExpired', event);
  await completeReceiveWork(ctx, record, 'expired');
}
