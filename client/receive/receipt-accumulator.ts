/**
 * Delivery receipt batching accumulator and shared subscription state contracts.
 *
 * Extracted from signal-relay-subscription.ts so receive-queue.ts and state.ts
 * depend on this leaf module without forming a cycle with subscription handling.
 */

import type { Envelope } from '../../remote/signal-relay/types';
import type { RetryRequest } from '../../internal/sesame/types';
import type { ParsedReceiptContent, ParsedTypingContent } from '../contracts/content-adapter';
import type { SignalProtocolClientContext } from '../contracts/types';
import type { RetryRequestAttempt } from '../retry';
import type { SignalProtocolServiceCipher } from '../cipher/service-cipher';

/**
 * Shared delivery context used by both the receive queue and the subscription
 * handler (without referencing ReceiveQueue itself).
 */
export interface SignalProtocolRelayDeliveryContext extends SignalProtocolClientContext {
  cipher: SignalProtocolServiceCipher;
  /** Ends lock waits when the tracked receive work stops. */
  stopSignal?: AbortSignal;
}

/** Accumulates delivery receipt timestamps per sender for batching */
export interface ReceiptAccumulator {
  /**
   * senderUserId → the waiting timestamps, when the first of them arrived,
   * and the settle callback of each timestamp
   */
  pending: Map<string, ReceiptBatch>;
  timers: Map<string, ReturnType<typeof setTimeout>>; // senderUserId → flush timer
  /**
   * True from the first receipt flush of stop() to the end of the step that
   * clears its tracking state. The hold also ends when stop() throws in
   * those steps. A batch then sets no timer and does not flush at
   * RECEIPT_BATCH_MAX, and client.stopRelaySubscription() does not flush it. stop()
   * sends the batches that wait at each of its flushes and drops a batch
   * made during the hold after its last flush.
   */
  held: boolean;
}

/** The waiting delivery receipts of one sender. */
export interface ReceiptBatch {
  timestamps: number[];
  firstArrivalAt: number;
  /** One callback per timestamp. It gets the error of a failed send. */
  settles: Array<(error?: unknown) => void>;
}

/** A batch flushes this long after its last arrival. */
export const RECEIPT_BATCH_DELAY_MS = 3_000;
/** A batch flushes no later than this long after its first arrival. */
export const RECEIPT_BATCH_MAX_AGE_MS = 30_000;
/** A batch flushes when it holds this many timestamps. */
export const RECEIPT_BATCH_MAX = 100;
/**
 * stop() waits this long, from its start, for the delivery receipt sends in
 * progress and for the receipt sends that it starts.
 */
export const STOP_RECEIPT_FLUSH_MS = 5_000;

/**
 * Mutable state for relay subscription (passed by client, mutated in place)
 */
export interface SignalProtocolRelaySubscriptionState {
  /** Timestamp of last forced prekey rotation */
  lastPreKeyRotationTime: number;
  /** LRU-capped map: senderId → {count, lastReceivedTime} for rate limiting */
  retryRateLimitCounts: Map<string, { count: number; lastReceivedTime: number }>;
  /** Accumulator for batching delivery receipts */
  receiptAccumulator: ReceiptAccumulator;
}

/**
 * Callbacks that delegate back to SignalProtocolClient methods
 */
export interface SignalProtocolRelaySubscriptionCallbacks {
  /** Generate replacement prekeys and upload their public material. */
  forcePreKeyRotation: () => Promise<void>;
  /** Handle delivery receipt message */
  handleDeliveryReceipt: (
    envelope: Envelope,
    receipt: ParsedReceiptContent | null
  ) => Promise<void>;
  /** Handle typing indicator message */
  handleTypingIndicator: (envelope: Envelope, typing: ParsedTypingContent | null) => Promise<void>;
  /** Send delivery receipt back to sender (all devices) */
  sendDeliveryReceipt: (userId: string, timestamps: number[]) => Promise<void>;
  /**
   * Resend the message that a `retry_request` envelope asks for, or refuse
   * it. A throw keeps the request envelope unacknowledged. The resend
   * derives its client message ID from the retry ID that the request
   * carries. The sender encrypts one resend for each request envelope ID.
   */
  handleRetryRequest: (
    request: RetryRequest,
    retry: RetryRequestAttempt | undefined
  ) => Promise<void>;
}

/**
 * Configuration constants for relay subscription
 */
export interface SignalProtocolRelaySubscriptionConfig {
  /** Debounce interval for forced prekey rotations in ms */
  keyRotationDebounceMs: number;
  /** Background pulls retain failed envelopes instead of acknowledging retry requests. */
  acknowledgeFailures?: boolean;
}

/**
 * Accumulate a delivery receipt timestamp for batching.
 *
 * Receipts are collected per sender. A batch flushes when it reaches
 * RECEIPT_BATCH_MAX, or at the earlier of RECEIPT_BATCH_DELAY_MS after its
 * last arrival and RECEIPT_BATCH_MAX_AGE_MS after its first arrival. So steady
 * traffic delays a receipt by at most RECEIPT_BATCH_MAX_AGE_MS. While the
 * accumulator is held, the batch waits for stop() to flush it.
 */
export function accumulateDeliveryReceipt(
  acc: ReceiptAccumulator,
  senderUserId: string,
  timestamp: number,
  flush: (userId: string, timestamps: number[]) => Promise<void>,
  logger: SignalProtocolRelayDeliveryContext['logger']
): Promise<void> {
  const now = Date.now();
  const batch = acc.pending.get(senderUserId) ?? {
    timestamps: [],
    firstArrivalAt: now,
    settles: [],
  };
  const sent = new Promise<void>((resolve, reject) => {
    batch.settles.push((error) => (error === undefined ? resolve() : reject(error)));
  });
  batch.timestamps.push(timestamp);
  acc.pending.set(senderUserId, batch);
  if (acc.held) return sent;

  if (batch.timestamps.length >= RECEIPT_BATCH_MAX) {
    void flushReceipts(acc, senderUserId, flush, logger);
    return sent;
  }

  const existingTimer = acc.timers.get(senderUserId);
  if (existingTimer) clearTimeout(existingTimer);

  const flushAt = Math.min(
    now + RECEIPT_BATCH_DELAY_MS,
    batch.firstArrivalAt + RECEIPT_BATCH_MAX_AGE_MS
  );
  acc.timers.set(
    senderUserId,
    setTimeout(() => {
      void flushReceipts(acc, senderUserId, flush, logger);
    }, Math.max(0, flushAt - now))
  );
  return sent;
}

/**
 * Flush the waiting delivery receipts of every sender, once each.
 *
 * Each batch leaves the accumulator and its timer stops, so no later timer
 * sends it again. Call this before the relay subscription closes. The
 * returned promises settle when the sends finish. They never reject.
 */
export function flushPendingReceipts(
  acc: ReceiptAccumulator,
  flush: (userId: string, timestamps: number[]) => Promise<void>,
  logger: SignalProtocolRelayDeliveryContext['logger']
): Promise<void>[] {
  const sends: Promise<void>[] = [];
  for (const senderUserId of [...acc.pending.keys()]) {
    const send = flushReceipts(acc, senderUserId, flush, logger);
    if (send) sends.push(send);
  }
  return sends;
}

/**
 * Flush accumulated delivery receipts for a sender. The returned promise
 * settles when the send finishes, and never rejects. It is undefined when the
 * sender has no waiting receipt.
 */
function flushReceipts(
  acc: ReceiptAccumulator,
  senderUserId: string,
  flush: (userId: string, timestamps: number[]) => Promise<void>,
  logger: SignalProtocolRelayDeliveryContext['logger']
): Promise<void> | undefined {
  const timer = acc.timers.get(senderUserId);
  if (timer) clearTimeout(timer);
  acc.timers.delete(senderUserId);

  const batch = acc.pending.get(senderUserId);
  acc.pending.delete(senderUserId);
  if (!batch?.timestamps.length) return undefined;

  // The batch timer does not wait for the send. stop() does. Each
  // timestamp learns the result, so the receive queue keeps a receipt that
  // failed and sends it again.
  return flush(senderUserId, batch.timestamps).then(
    () => {
      for (const settle of batch.settles) settle();
    },
    (err: unknown) => {
      logger.warn('Failed to flush delivery receipts', {
        category: 'E2EE',
        data: { senderUserId, error: (err as Error).message },
      });
      for (const settle of batch.settles) settle(err ?? new Error('Receipt send failed'));
    }
  );
}
