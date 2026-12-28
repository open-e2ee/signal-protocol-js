import type { Envelope } from '../../remote/signal-relay/types';
import type { ReceiveWorkQuery, ReceiveWorkRecord } from '../../types/api';
import {
  getProcessedEnvelope,
  hasReceivedTimestamp,
  recordReceivedTimestamp,
  storeProcessedEnvelope,
  withProcessedEnvelopeLock,
  type ReceivedMessageKey,
} from '../../local/store/reliability';
import {
  RECEIVE_WORK_DEFAULT_LIMIT,
  signalProtocolRelayOwnsReceipt,
  sizedReceiveWork,
  withSignalProtocolRelayOwnsReceipt,
} from '../../local/store/receive-work';
import type { SignalProtocolClientHooks } from '../contracts/event-hooks';
import { ReceiptSendTerminalError } from '../send/messages';
import { isReceiveExpired, receiveExpiresAt } from './receive-expiry';
import { ReceiveHookTimeout } from './receive-hook-bound';
import { runConversationLanes } from './receive-queue-lanes';
import { SIGNAL_RELAY_RECEIPT_REPLY_MS } from '../signal-relay-wire/signal-relay-receipt-join';
import { raiseArrivalSeq } from './receive-work-seed';
import { accumulateDeliveryReceipt } from './receipt-accumulator';
import {
  SignalProtocolRelayWorkStopped,
  rethrowSignalProtocolRelayWorkStopped,
  type SignalProtocolRelayWork,
  type SignalProtocolRelayWorkTracker,
} from '../signal-relay-wire/signal-relay-work';
import type { CommittedContent } from '../cipher/service-cipher';
import type { ResolvedReceiveQueuePolicy } from '../contracts/storage-protection';
import {
  RECEIVE_RETRY_BACKOFF_MS,
  RECEIVE_HOOK_ATTEMPT_CAP,
  MAX_TIMER_DELAY_MS,
  WAIT,
  DONE,
  receiptEndsAt,
  NOT_DELIVERED,
  ReceiveHookMissing,
  groupConversation,
  storedConversationOf,
  managedGroupOf,
  conversationOf,
  waitForGroupUpdate,
  retriesCap,
  block,
  isBlocked,
  withoutContent,
  completeReceiveWork,
  reportResendRecovered,
  denyReceiveWork,
  blockReceiveWork,
  awaitReceiveCompletion,
  expireReceiveWork,
  type ReceiveQueuePass,
  type ReceiveQueuePassResult,
  type RecordStep,
  type Delivery,
  type BlockedConversations,
  type CappedRetry,
} from './receive-work-ops';

/**
 * The processor of the stored receive records. One instance serves one
 * client.
 *
 * @internal
 */
export class ReceiveQueue {
  private timer: ReturnType<typeof setTimeout> | undefined;
  private armedAt = Infinity;
  private resumeTimer: ReturnType<typeof setTimeout> | undefined;
  private tail: Promise<void> = Promise.resolve();
  private queued = false;
  private stopped = true;
  /** The start time of this run. A join window that began earlier has passed. */
  private startedAt = Infinity;
  private afterResume: (() => void) | undefined;
  /** True once the resume of this run succeeded. */
  private resumed = false;
  private starting: Promise<void> = Promise.resolve();
  /** Settles when the first resume of this run ends, or at stop(). */
  private seeding: Promise<void> = Promise.resolve();
  private endSeeding: (() => void) | undefined;
  /** Records that a receive path holds. A pass skips them. */
  private readonly held = new Map<string, number>();
  /** The next attempt time of a record whose hook or receipt send failed. */
  private readonly backoff = new Map<string, number>();
  /**
   * The conversation key of each record that a pass restored and that is
   * still in the queue, so a record in backoff holds back its conversation
   * and not only its sender account. See "Order key" in the module comment.
   */
  private readonly conversations = new Map<string, string>();
  /**
   * Records whose receipt waits in the receipt batch, or whose completion
   * after the send is not written yet. stop() keeps them, so
   * a pass during stop() does not batch a receipt that stop() sends. start()
   * clears them, because stop() drops a batch that it does not send.
   */
  private readonly receiptsInFlight = new Set<string>();
  /** The receipt decisions of the Relay that are not written yet. */
  private readonly decisions = new Map<string, boolean>();
  /**
   * The receipt batch of each record that waits for the receipt decision of
   * the Relay. stop() keeps them: its release of the join decides each one,
   * and a record that the Relay does not receipt then puts its receipt in
   * the batch that stop() sends.
   */
  private readonly joinWaits = new Map<string, () => void>();
  /** Groups whose fetch completed since the last pass. */
  private wokenGroups = new Set<string>();
  /**
   * The next background pass also retries the records at the hook attempt
   * cap that the hook did not get since the last start.
   */
  private cappedRetryDue = false;
  /**
   * The records at the hook attempt cap that the hook got since the last
   * start. Only `processPending` runs them again before the next start.
   */
  private readonly offeredAtCap = new Set<string>();

  constructor(
    private readonly signalRelayWork: SignalProtocolRelayWorkTracker,
    /** The resolved `protocol.receiveQueue` policy. */
    readonly policy: ResolvedReceiveQueuePolicy,
    private readonly pass: (work: SignalProtocolRelayWork) => ReceiveQueuePass,
    /**
     * Runs once in each run of the queue, after its resume and before its
     * first pass, which expires the records past their age. The client
     * starts the stale device record cleanup from it.
     */
    private readonly onResumed?: () => void
  ) {}

  /**
   * Start the queue. It writes outcome 1 again for each stored resend (the
   * V9 resume) and raises the arrival counter to the stored records, then
   * calls `afterResume`, then runs a pass. A resume that
   * fails is logged and runs again after the backoff, and `afterResume`
   * waits for it. The promise never rejects.
   *
   * @param afterResume - Starts the retry request lifecycle.
   */
  start(afterResume?: () => void): Promise<void> {
    if (!this.stopped) {
      // A start of a running queue waits for its resume.
      if (afterResume !== undefined) {
        if (this.resumed) afterResume();
        else {
          const earlier = this.afterResume;
          this.afterResume = () => {
            earlier?.();
            afterResume();
          };
        }
      }
      return this.starting;
    }
    this.stopped = false;
    this.resumed = false;
    this.startedAt = Date.now();
    // The join window of a waiting record began before this start, so it
    // has passed. A receipt batch of the earlier run is sent or dropped.
    this.joinWaits.clear();
    this.receiptsInFlight.clear();
    this.afterResume = afterResume;
    let endSeeding!: () => void;
    this.seeding = new Promise((resolve) => {
      endSeeding = resolve;
    });
    this.endSeeding = endSeeding;
    this.starting = this.resumeThenRun(endSeeding);
    return this.starting;
  }

  /**
   * Wait until the first resume of this run ends. The resume raises the
   * arrival counter to the stored records, so a record that a receive path
   * admits after this wait sorts after them, even when the clock stepped
   * back across a restart. A receive path waits before it takes a lock,
   * because the resume takes the processed envelope locks. After a failed
   * resume, the counter covers only the records that the resume paged.
   * A `stop()` during the first resume settles the promise, and the counter
   * then covers only the records that the resume paged before the stop.
   * The promise never rejects.
   */
  seeded(): Promise<void> {
    return this.seeding;
  }

  /** Clear the timers. No pass starts until the next start(). */
  stop(): void {
    this.stopped = true;
    this.clear();
    if (this.resumeTimer !== undefined) clearTimeout(this.resumeTimer);
    this.resumeTimer = undefined;
    this.afterResume = undefined;
    this.endSeeding?.();
    this.endSeeding = undefined;
    this.decisions.clear();
    this.backoff.clear();
    this.conversations.clear();
    this.wokenGroups.clear();
    this.cappedRetryDue = false;
    this.offeredAtCap.clear();
  }

  /**
   * Hold one record while a receive path commits it. The Relay subscription
   * and the hosted pull keep the hold until the acknowledgment of the
   * envelope settles. A pass skips a held record and each later record of
   * its conversation.
   *
   * @returns The release of the hold. The release does not wake the queue,
   * so the caller wakes it after the release.
   */
  hold(workId: string): () => void {
    this.held.set(workId, (this.held.get(workId) ?? 0) + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const count = (this.held.get(workId) ?? 1) - 1;
      if (count > 0) this.held.set(workId, count);
      else this.held.delete(workId);
    };
  }

  /**
   * Run a pass soon. With a group, the records that wait for that group get
   * their group decision again in that pass.
   */
  wake(groupId?: string): void {
    if (groupId !== undefined) this.wokenGroups.add(groupId);
    this.schedule(Date.now());
  }

  /**
   * Run a pass soon that also retries each record at the hook attempt cap
   * that the hook did not get since the last start. The registration of
   * `onMessageDecrypted` calls it.
   */
  retryFailedHooks(): void {
    this.cappedRetryDue = true;
    this.schedule(Date.now());
  }

  /**
   * Take the receipt decision of the Relay for one record. Each stored
   * record keeps it, so a restart in any stage before the completion does
   * not send a receipt that the Relay owns.
   *
   * @param owned - True when the Relay sends the receipt.
   */
  joinDecided(workId: string, owned: boolean): void {
    const batchReceipt = this.joinWaits.get(workId);
    this.joinWaits.delete(workId);
    if (this.stopped) {
      // stop() releases the join, and then sends the receipt batches. The
      // record stays receipt-due until a pass after the next start completes
      // it, so a stop that ends the send loses no receipt.
      if (!owned) batchReceipt?.();
      return;
    }
    this.decisions.set(workId, owned);
    // The write runs between passes, so a pass never acts on a revision that
    // this write replaced.
    void this.exclusive(() =>
      this.signalRelayWork.run(async (work) => {
        const { storage } = this.pass(work).ctx;
        const record = await storage.getReceiveWork(workId);
        work.proceed();
        // The record keeps the decision once it is durable, or it completed.
        if (!record || signalProtocolRelayOwnsReceipt(record) !== undefined) {
          this.decisions.delete(workId);
          return;
        }
        const written = await storage.putReceiveWork(
          sizedReceiveWork(
            withSignalProtocolRelayOwnsReceipt({ ...record, revision: record.revision + 1 }, owned)
          ),
          record.revision
        );
        if (written) this.decisions.delete(workId);
      })
    )
      .catch(() => undefined)
      .finally(() => this.schedule(Date.now()));
  }

  /**
   * Run one pass now, in the caller's turn, and stop between records at the
   * deadline. A pass that runs waits first.
   */
  processPending(options: { readonly deadlineMs?: number } = {}): Promise<ReceiveQueuePassResult> {
    const deadline =
      options.deadlineMs === undefined ? Infinity : Date.now() + Math.max(0, options.deadlineMs);
    return this.exclusive(async () => {
      // This pass retries the records at the cap. A pass that ends before
      // them arms the capped retry again.
      this.cappedRetryDue = false;
      let result: ReceiveQueuePassResult = { processed: 0, remaining: 0 };
      await this.signalRelayWork.run(async (work) => {
        result = await this.runPass(work, deadline, 'all');
      });
      return result;
    });
  }

  /** @param endSeeding - Settles `seeded()` of the run after the first attempt. */
  private async resumeThenRun(endSeeding?: () => void): Promise<void> {
    let resumed = false;
    await this.signalRelayWork
      .run(async (work) => {
        resumed = await this.resume(work);
      })
      .catch(() => undefined);
    endSeeding?.();
    if (this.stopped) return;
    if (!resumed) {
      if (this.resumeTimer !== undefined) clearTimeout(this.resumeTimer);
      const timer = setTimeout(() => {
        if (this.resumeTimer !== timer) return;
        this.resumeTimer = undefined;
        void this.resumeThenRun();
      }, RECEIVE_RETRY_BACKOFF_MS);
      (timer as { unref?: () => void }).unref?.();
      this.resumeTimer = timer;
      return;
    }
    this.resumed = true;
    this.onResumed?.();
    const afterResume = this.afterResume;
    this.afterResume = undefined;
    afterResume?.();
    this.cappedRetryDue = true;
    await this.run();
  }

  /**
   * The V9 resume: write outcome 1 for each stored record of a resend whose
   * failed envelope has no fulfilled record. A crash between the receive
   * commit and the outcome-1 write leaves such a record. The resume also
   * raises the arrival counter to the largest stored `arrivalSeq`.
   *
   * @returns False when a store step failed. The failure is logged.
   */
  private async resume(work: SignalProtocolRelayWork): Promise<boolean> {
    const { storage, logger } = this.pass(work).ctx;
    try {
      let after: ReceiveWorkQuery['after'];
      for (;;) {
        const page = await storage.listReceiveWork({
          ...(after !== undefined && { after }),
          limit: RECEIVE_WORK_DEFAULT_LIMIT,
        });
        for (const record of page) {
          work.proceed();
          after = { arrivalSeq: record.arrivalSeq, workId: record.workId };
          // The pages run in arrival order, so the counter ends at the
          // largest stored value.
          raiseArrivalSeq(storage, record.arrivalSeq);
          const failed = record.failedEnvelopeId;
          if (failed === undefined) continue;
          await withProcessedEnvelopeLock(storage, failed, async () => {
            if ((await getProcessedEnvelope(storage, failed))?.fulfilled) return;
            await storeProcessedEnvelope(storage, failed, Date.now(), undefined, true);
          });
        }
        if (page.length < RECEIVE_WORK_DEFAULT_LIMIT) return true;
      }
    } catch (error) {
      rethrowSignalProtocolRelayWorkStopped(error);
      logger.warn('The receive queue failed to resume the stored resends', {
        category: 'E2EE',
        data: { behavior: 'RECEIVE_RESUME_FAILED', error: (error as Error).message },
      });
      return false;
    }
  }

  /**
   * Arm the timer for the given time when it is earlier than the armed time.
   * A pass that is due now holds the process open, so the work that woke
   * the queue completes. A later pass, such as a backoff or an expiry, does
   * not hold it.
   */
  private schedule(at: number): void {
    if (this.stopped || at >= this.armedAt) return;
    this.clear();
    this.armedAt = at;
    const delay = Math.min(MAX_TIMER_DELAY_MS, Math.max(0, at - Date.now()));
    const timer = setTimeout(() => {
      if (this.timer !== timer) return;
      this.timer = undefined;
      this.armedAt = Infinity;
      void this.run();
    }, delay);
    if (delay > 0) (timer as { unref?: () => void }).unref?.();
    this.timer = timer;
  }

  private clear(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    this.armedAt = Infinity;
  }

  /** Run tasks one at a time. */
  private exclusive<T>(task: () => Promise<T>): Promise<T> {
    const result = this.tail.then(task);
    this.tail = result.then(
      () => undefined,
      () => undefined
    );
    return result;
  }

  /** Run a background pass. A call while a pass waits to start adds no pass. */
  private run(): Promise<void> {
    if (this.queued) return this.tail;
    this.queued = true;
    return this.exclusive(async () => {
      this.queued = false;
      if (this.stopped) return;
      const retryCapped = this.cappedRetryDue;
      this.cappedRetryDue = false;
      // A pass logs its own failures. SignalProtocolRelayWorkStopped ends the pass.
      await this.signalRelayWork
        .run((work) =>
          this.runPass(work, Infinity, retryCapped ? 'unoffered' : 'none').then(() => undefined)
        )
        .catch(() => undefined);
    });
  }

  /**
   * @param cappedRetry - The records at the hook attempt cap that the pass
   *   also retries.
   */
  private async runPass(
    work: SignalProtocolRelayWork,
    deadline: number,
    cappedRetry: CappedRetry
  ): Promise<ReceiveQueuePassResult> {
    const pass = this.pass(work);
    const { storage, logger } = pass.ctx;
    const woken = this.wokenGroups;
    this.wokenGroups = new Set();
    const blocked: BlockedConversations = new Map();
    let next = Infinity;
    let processed = 0;
    let remaining = 0;
    let after: ReceiveWorkQuery['after'];
    let timedOut = false;
    // In a capped-retry pass, a record at the hook attempt cap runs after
    // every other record of the pass. See "Failed hook" in the module comment.
    const capped: ReceiveWorkRecord[] = [];
    const visit = async (record: ReceiveWorkRecord): Promise<void> => {
      if (!timedOut && Date.now() >= deadline) {
        timedOut = true;
        // The records that this pass skips get their group decision again
        // in the next pass.
        for (const groupId of woken) this.wokenGroups.add(groupId);
      }
      if (timedOut) {
        if (record.stage !== 'awaiting-completion') remaining++;
        return;
      }
      work.proceed();
      let step: RecordStep;
      try {
        step = await this.step(pass, work, record, blocked, woken, cappedRetry);
      } catch (error) {
        rethrowSignalProtocolRelayWorkStopped(error);
        logger.warn('A receive record failed in the receive queue', {
          category: 'E2EE',
          data: {
            workId: record.workId,
            behavior: 'RECEIVE_QUEUE_RECORD_FAILED',
            error: (error as Error).message,
          },
        });
        block(blocked, record, this.conversationOf(record));
        const retryAt = Date.now() + RECEIVE_RETRY_BACKOFF_MS;
        this.backoff.set(record.workId, retryAt);
        step = WAIT(retryAt);
      }
      if (step.processed) processed++;
      else if (record.stage !== 'awaiting-completion') remaining++;
      next = Math.min(next, step.next);
    };
    const laneOf = (r: ReceiveWorkRecord): string | null =>
      r.groupId !== undefined ? groupConversation(r.groupId) : (this.conversations.get(r.workId) ?? null);
    let finished = false;
    try {
      for (;;) {
        const page = await storage.listReceiveWork({ ...(after !== undefined && { after }), limit: RECEIVE_WORK_DEFAULT_LIMIT });
        const ready: ReceiveWorkRecord[] = [];
        for (const record of page) {
          after = { arrivalSeq: record.arrivalSeq, workId: record.workId };
          if (retriesCap(record, cappedRetry, this.offeredAtCap)) capped.push(record);
          else ready.push(record);
        }
        await runConversationLanes(ready, laneOf, visit);
        if (page.length < RECEIVE_WORK_DEFAULT_LIMIT) break;
      }
      await runConversationLanes(capped, laneOf, visit);
      finished = true;
    } finally {
      // A capped-retry pass that ends early, such as at a failed page read,
      // did not run the records at the cap, or did not reach them. The next
      // pass retries them.
      if (cappedRetry !== 'none' && !finished) this.cappedRetryDue = true;
    }
    // The next pass retries the records at the cap that this pass skipped.
    if (timedOut && capped.length > 0) this.cappedRetryDue = true;
    if (timedOut) next = Date.now();
    if (next !== Infinity) this.schedule(next);
    return { processed, remaining };
  }

  /**
   * Drop the in-memory state of a record that left the queue: it completed,
   * it waits for `completeReceive`, or the application discarded it.
   */
  forget(workId: string): void {
    this.decisions.delete(workId);
    this.backoff.delete(workId);
    this.conversations.delete(workId);
    this.offeredAtCap.delete(workId);
    this.joinWaits.delete(workId);
  }

  /**
   * The conversation key of a record: the key of its content when a pass
   * restored it, otherwise its stored key.
   */
  private conversationOf(record: ReceiveWorkRecord): string {
    return this.conversations.get(record.workId) ?? storedConversationOf(record);
  }

  /** Handle one record. */
  private async step(
    pass: ReceiveQueuePass,
    work: SignalProtocolRelayWork,
    record: ReceiveWorkRecord,
    blocked: BlockedConversations,
    woken: ReadonlySet<string>,
    cappedRetry: CappedRetry
  ): Promise<RecordStep> {
    const { ctx } = pass;
    const now = Date.now();
    const conversation = this.conversationOf(record);
    // The receive path of a held record runs. It wakes the queue after the release.
    if (this.held.has(record.workId)) {
      block(blocked, record, conversation);
      return WAIT(Infinity);
    }
    const expiresAt = receiveExpiresAt(record);
    if (isReceiveExpired(record, now)) {
      // The application has the content of a receipt-due record.
      if (record.stage === 'receipt-due') await completeReceiveWork(ctx, record);
      else await expireReceiveWork(ctx, record);
      this.forget(record.workId);
      return DONE;
    }
    if (record.stage === 'receipt-due' && now >= receiptEndsAt(record)) {
      // The receipt lifespan ended. The application has the content.
      await completeReceiveWork(ctx, record);
      this.forget(record.workId);
      return DONE;
    }
    if (record.stage === 'awaiting-completion') return WAIT(expiresAt);
    if (record.stage === 'receipt-due') return this.receiptStep(pass, record, now);
    // An earlier record of the conversation holds back this record. See
    // "Order key" in the module comment.
    if (isBlocked(blocked, record, conversation)) {
      // The next pass after the blocker clears decides on the woken group.
      if (record.groupId !== undefined && woken.has(record.groupId)) {
        this.wokenGroups.add(record.groupId);
      }
      if (record.groupId !== undefined && conversation === groupConversation(record.groupId)) {
        await waitForGroupUpdate(ctx, record, record.groupId);
      }
      return WAIT(expiresAt);
    }
    // A record at the hook attempt cap holds back no record. See "Failed
    // hook" in the module comment.
    if (
      (record.hookAttempts ?? 0) >= RECEIVE_HOOK_ATTEMPT_CAP &&
      !retriesCap(record, cappedRetry, this.offeredAtCap)
    ) {
      return WAIT(expiresAt);
    }
    const retryAt = this.backoff.get(record.workId);
    if (retryAt !== undefined && retryAt > now) {
      block(blocked, record, conversation);
      return WAIT(Math.min(retryAt, expiresAt));
    }
    if (
      record.blockedOn !== undefined &&
      record.dueAt > now &&
      !(record.groupId !== undefined && woken.has(record.groupId))
    ) {
      block(blocked, record, conversation);
      return WAIT(Math.min(record.dueAt, expiresAt));
    }
    return this.processRecord(pass, work, record, blocked, now, expiresAt);
  }

  /** Decide on the group of one decrypted record and deliver its content. */
  private async processRecord(
    pass: ReceiveQueuePass,
    work: SignalProtocolRelayWork,
    record: ReceiveWorkRecord,
    blocked: BlockedConversations,
    now: number,
    expiresAt: number
  ): Promise<RecordStep> {
    const { ctx } = pass;
    const restored = await ctx.cipher.restoreCommitted(record, work.stopSignal);
    if (restored.kind === 'denied') {
      await denyReceiveWork(ctx, record, restored, restored.error);
      this.forget(record.workId);
      return DONE;
    }
    const { content } = restored;
    // A null message carries no content. Its receive consumed it.
    if (content.inspected.nullMessage) {
      await completeReceiveWork(ctx, record);
      this.forget(record.workId);
      return DONE;
    }
    // A GroupKeySync from an own device is SDK content. Its receive applies
    // the group master key, and the application never gets it.
    if (await ctx.cipher.consumeGroupKeySync(content)) {
      await completeReceiveWork(ctx, record);
      this.forget(record.workId);
      return DONE;
    }
    // A first sync from device 1 is SDK content too. Its callback runs as
    // app code of this work. A callback that throws leaves the record open,
    // so the pass retries it.
    if (await ctx.cipher.consumeFirstSync(content, work)) {
      await completeReceiveWork(ctx, record);
      this.forget(record.workId);
      return DONE;
    }
    // The pass knows the conversation of the content only now. An earlier
    // record of that conversation holds back this record before its group
    // decision, so a later record never applies a group change first. See
    // "Order key" in the module comment.
    const conversation = conversationOf(record, content, ctx.userId);
    this.conversations.set(record.workId, conversation);
    if (isBlocked(blocked, record, conversation)) {
      const groupId = record.groupId ?? managedGroupOf(content);
      if (groupId !== null && conversation === groupConversation(groupId)) {
        await waitForGroupUpdate(ctx, record, groupId);
      }
      return WAIT(expiresAt);
    }
    // A verification state sync from an own device updates the trust state
    // of its target. The application still gets the content. A second pass
    // of the record applies it again, with no further change.
    await ctx.cipher.applyVerificationStateSync(content);
    const decision = await ctx.cipher.decideGroupContent(content);
    work.proceed();
    if (decision.kind === 'denied') {
      await denyReceiveWork(ctx, record, content, decision.error);
      this.forget(record.workId);
      return DONE;
    }
    if (decision.kind === 'unavailable') {
      const dueAt = await blockReceiveWork(ctx, record, content, decision, now, expiresAt);
      block(blocked, record, conversation);
      return WAIT(dueAt);
    }
    if (record.origin === 'caller') {
      // The application completes a helper receive.
      await awaitReceiveCompletion(ctx, record, decision.groupId, expiresAt);
      this.forget(record.workId);
      return DONE;
    }
    // The attempt count is durable before the hook runs, so a hook that
    // ends the process counts as an attempt. A pass with no registered hook
    // makes no attempt. See "Failed hook" in the module comment.
    const receive = ctx.hooks?.onMessageDecrypted;
    let attempted = record;
    if (receive) {
      attempted = sizedReceiveWork({
        ...record,
        revision: record.revision + 1,
        hookAttempts: (record.hookAttempts ?? 0) + 1,
      });
      // Another writer changed the record. A later pass reads it again.
      if (!(await ctx.storage.putReceiveWork(attempted, record.revision))) {
        block(blocked, record, conversation);
        return WAIT(Math.min(Date.now() + RECEIVE_RETRY_BACKOFF_MS, expiresAt));
      }
      // The hook gets a record at the cap once per start.
      if ((attempted.hookAttempts ?? 0) >= RECEIVE_HOOK_ATTEMPT_CAP) {
        this.offeredAtCap.add(record.workId);
      }
    }
    const retryAt = Date.now() + RECEIVE_RETRY_BACKOFF_MS;
    let delivery: Delivery;
    try {
      delivery = await this.deliver(pass, attempted, content, decision.groupId, receive);
    } catch (error) {
      rethrowSignalProtocolRelayWorkStopped(error);
      // The registration of onMessageDecrypted wakes the queue. See
      // "Missing hook" in the module comment.
      if (error instanceof ReceiveHookMissing) {
        block(blocked, record, conversation);
        return WAIT(expiresAt);
      }
      // The count of this attempt is already stored. A timeout counts as a
      // failure, and the receive hook bound logged it.
      const hookAttempts = attempted.hookAttempts ?? 0;
      if (!(error instanceof ReceiveHookTimeout)) {
        ctx.logger.warn('The application failed to take received content', {
          category: 'E2EE',
          data: {
            messageId: content.messageId,
            behavior: 'RECEIVE_HOOK_FAILED',
            hookAttempts,
            error: (error as Error).message,
          },
        });
      }
      if (hookAttempts >= RECEIVE_HOOK_ATTEMPT_CAP) {
        this.backoff.delete(record.workId);
        return WAIT(expiresAt);
      }
      this.backoff.set(record.workId, retryAt);
      block(blocked, record, conversation);
      return WAIT(Math.min(retryAt, expiresAt));
    }
    work.proceed();
    this.backoff.delete(record.workId);
    const { owesReceipt, received } = delivery;
    if (!owesReceipt) {
      await completeReceiveWork(ctx, attempted, undefined, received);
      this.forget(record.workId);
      return DONE;
    }
    const at = Date.now();
    const contentTimestamp = content.inspected.timestamp;
    const { senderTimestamp: _envelopeTimestamp, ...withoutTimestamp } =
      withoutContent(attempted);
    const decided = this.decisions.get(record.workId);
    const dueRecord: ReceiveWorkRecord = {
      ...withoutTimestamp,
      revision: attempted.revision + 1,
      stage: 'receipt-due',
      // The receipt names the content timestamp, or receivedAt.
      ...(typeof contentTimestamp === 'number' &&
        Number.isSafeInteger(contentTimestamp) && { senderTimestamp: contentTimestamp }),
      dueAt: record.ackIntent?.hasReceiptJoin ? record.ackIntent.at + SIGNAL_RELAY_RECEIPT_REPLY_MS : at,
      ...(received !== undefined && { received }),
    };
    const due = sizedReceiveWork(
      decided === undefined ? dueRecord : withSignalProtocolRelayOwnsReceipt(dueRecord, decided)
    );
    if (!(await ctx.storage.putReceiveWork(due, attempted.revision))) {
      this.forget(record.workId);
      return DONE;
    }
    // Record key after receipt-due write (and again on receipt completion).
    if (received !== undefined) await recordReceivedTimestamp(ctx.storage, received);
    // The record keeps the decision.
    if (decided !== undefined) this.decisions.delete(record.workId);
    if (due.failedEnvelopeId !== undefined) await reportResendRecovered(ctx, due.failedEnvelopeId, true);
    const receipt = await this.receiptStep(pass, due, at);
    return { next: receipt.next, processed: true };
  }

  /**
   * Give authorized content to the application.
   *
   * @param receive - The `onMessageDecrypted` hook that the attempt count
   *   covers, or undefined when the application has not registered it.
   * @returns Whether the content owes a delivery receipt, and the key of
   *   content that the hook took.
   */
  private async deliver(
    pass: ReceiveQueuePass,
    record: ReceiveWorkRecord,
    content: CommittedContent,
    groupId: string | null,
    receive: SignalProtocolClientHooks['onMessageDecrypted']
  ): Promise<Delivery> {
    const { ctx, callbacks } = pass;
    const { inspected } = content;
    let decrypted = ctx.cipher.decryptedEnvelopeOf(content, groupId);
    // A resend with group content gives the content of its failed group
    // message, so the application gets it under the ID of that message.
    if (record.failedEnvelopeId !== undefined && decrypted.isGroup) {
      decrypted = { ...decrypted, messageId: record.failedEnvelopeId };
    }
    // A peer's profile key in authenticated 1:1 content. The exchange never throws.
    if (
      inspected.profileKey !== undefined &&
      !decrypted.isGroup &&
      decrypted.senderId !== ctx.userId
    ) {
      await ctx.profileKeys?.incoming(decrypted.senderId, inspected.profileKey);
    }
    // The commit installed the distribution. Content beside it continues.
    if (inspected.senderKeyDistribution && inspected.senderKeyDistributionOnly !== false) {
      return NOT_DELIVERED;
    }
    // A key-update DataMessage carries only the profile key, kept above.
    if (inspected.profileKeyUpdate) return NOT_DELIVERED;
    const authenticated: Envelope = {
      targetUserId: ctx.userId,
      targetDeviceId: ctx.deviceId,
      senderUserId: content.senderUserId,
      senderDeviceId: content.senderDeviceId,
      ciphertext: '',
      messageType: record.messageType ?? 'ciphertext',
      deliveryClass: 'ephemeral',
      timestamp: decrypted.timestamp,
      ...(record.envelopeId !== undefined && { id: record.envelopeId }),
      ...(content.serverTimestamp !== undefined && { serverTimestamp: content.serverTimestamp }),
    };
    if (inspected.receipt) {
      await callbacks.handleDeliveryReceipt(authenticated, inspected.receipt);
      return NOT_DELIVERED;
    }
    if (inspected.typing) {
      // Typing indicators are transient: no storage, no delivery receipt.
      await callbacks.handleTypingIndicator(authenticated, inspected.typing);
      return NOT_DELIVERED;
    }
    // A manual resend posts under a new message ID, so the envelope ID
    // check misses it. The device drops content whose sender user and
    // content timestamp match content that the application already has,
    // from any device of the sender. The key is recorded with the completion
    // of the receive, so a stop after the hook and before the completion runs
    // the hook again. When a receipt is owed, the key is recorded right after
    // the receipt-due write, and again with the completion of the receipt.
    const timestamp = inspected.timestamp;
    const delivered = ctx.contentAdapter.withoutGroupContext(decrypted.content);
    const received: ReceivedMessageKey | undefined =
      typeof timestamp === 'number' ? { senderUserId: content.senderUserId, timestamp } : undefined;
    if (received !== undefined && (await hasReceivedTimestamp(ctx.storage, received))) {
      return NOT_DELIVERED;
    }
    if (!receive) throw new ReceiveHookMissing();
    // The application gets the content as its sender gave it.
    await receive({ ...decrypted, content: delivered });
    const receipts = ctx.config.deliveryReceipts ?? 'auto';
    return {
      owesReceipt:
        inspected.shouldSendDeliveryReceipt &&
        ctx.relay !== undefined &&
        receipts !== 'off' &&
        Boolean(decrypted.timestamp),
      ...(received !== undefined && { received }),
    };
  }

  /**
   * Send the receipt of one `receipt-due` record, or complete the record
   * when the Relay owns the receipt or no receipt can go out. The record
   * keeps the receipt durable. See "Durable receipt" in the module comment.
   */
  private async receiptStep(
    pass: ReceiveQueuePass,
    record: ReceiveWorkRecord,
    now: number
  ): Promise<RecordStep> {
    const { ctx, state, callbacks } = pass;
    const owned = signalProtocolRelayOwnsReceipt(record) ?? this.decisions.get(record.workId);
    if (owned === true) {
      await completeReceiveWork(ctx, record);
      this.forget(record.workId);
      return DONE;
    }
    const { workId, senderUserId } = record;
    const receipts = ctx.config.deliveryReceipts ?? 'auto';
    const batchReceipt =
      ctx.relay !== undefined && receipts !== 'off'
        ? (): void => {
            accumulateDeliveryReceipt(
              state.receiptAccumulator,
              senderUserId,
              record.senderTimestamp ?? record.receivedAt,
              callbacks.sendDeliveryReceipt,
              ctx.logger
            ).then(
              () => this.receiptSettled(workId, undefined),
              (error: unknown) =>
                this.receiptSettled(workId, error ?? new Error('Receipt send failed'))
            );
          }
        : undefined;
    const intent = record.ackIntent;
    // After a restart, an intent with no decision means the window passed.
    if (
      owned === undefined &&
      intent?.hasReceiptJoin === true &&
      intent.at >= this.startedAt &&
      now < intent.at + SIGNAL_RELAY_RECEIPT_REPLY_MS
    ) {
      if (batchReceipt !== undefined) this.joinWaits.set(workId, batchReceipt);
      return WAIT(intent.at + SIGNAL_RELAY_RECEIPT_REPLY_MS);
    }
    this.joinWaits.delete(workId);
    if (this.receiptsInFlight.has(workId)) return WAIT(Infinity);
    const retryAt = this.backoff.get(workId);
    if (retryAt !== undefined && retryAt > now) return WAIT(retryAt);
    if (batchReceipt === undefined) {
      await completeReceiveWork(ctx, record);
      this.forget(workId);
      return DONE;
    }
    this.receiptsInFlight.add(workId);
    batchReceipt();
    return WAIT(Infinity);
  }

  /** Complete a record whose receipt went out, or retry its send later. */
  private receiptSettled(workId: string, error: unknown): void {
    // A stopped send sends again after the next start.
    if (error instanceof SignalProtocolRelayWorkStopped) {
      this.receiptsInFlight.delete(workId);
      return;
    }
    if (error !== undefined && !(error instanceof ReceiptSendTerminalError)) {
      if (this.stopped) {
        this.receiptsInFlight.delete(workId);
        return;
      }
      // A pass can expire the record while its send runs. Only a record that
      // still owes its receipt gets a backoff, so an expired record leaves no
      // in-memory state. The read and the backoff write run between passes,
      // so no pass expires the record between them. The record stays in
      // flight until the read ends, so a pass before then does not send its
      // receipt again. A failed read keeps the backoff, and a later pass
      // reads the record again.
      void this.exclusive(async () => {
        let owesReceipt = true;
        await this.signalRelayWork
          .run(async (work) => {
            const { ctx } = this.pass(work);
            const record = await ctx.storage.getReceiveWork(workId);
            work.proceed();
            owesReceipt = record?.stage === 'receipt-due';
          })
          .catch(() => undefined);
        this.receiptsInFlight.delete(workId);
        if (this.stopped) return;
        if (!owesReceipt) {
          this.forget(workId);
          return;
        }
        const retryAt = Date.now() + RECEIVE_RETRY_BACKOFF_MS;
        this.backoff.set(workId, retryAt);
        this.schedule(retryAt);
      });
      return;
    }
    // The receipt went out, or the Relay refused it for good. The record
    // stays in flight until its completion is written, so a pass before that
    // write does not send its receipt again. The completion runs between
    // passes, so no pass that listed the record before the completion
    // visits it after the in-flight mark ends. A completion that a client
    // stop stops leaves the record, and its receipt goes out again after the
    // next start.
    void this.exclusive(async () => {
      let retryAt: number | undefined;
      await this.signalRelayWork
        .run(async (work) => {
          const { ctx } = this.pass(work);
          const record = await ctx.storage.getReceiveWork(workId);
          work.proceed();
          if (record?.stage !== 'receipt-due') return;
          if (await completeReceiveWork(ctx, record)) this.forget(workId);
          else retryAt = Date.now();
        })
        .catch(() => {
          retryAt = Date.now() + RECEIVE_RETRY_BACKOFF_MS;
        });
      this.receiptsInFlight.delete(workId);
      if (retryAt !== undefined) this.schedule(retryAt);
    });
  }
}

export {
  RECEIVE_RETRY_BACKOFF_MS,
  RECEIVE_HOOK_ATTEMPT_CAP,
  RECEIPT_LIFESPAN_MS,
  completeReceiveWork,
  denyReceiveWork,
  blockReceiveWork,
  awaitReceiveCompletion,
  type ReceiveQueuePass,
  type ReceiveQueuePassResult,
} from './receive-work-ops';
