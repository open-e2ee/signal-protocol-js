/**
 * Outgoing message delivery-status tracking keyed by clientMessageId.
 */

import {
  indexRecord,
  parseJson,
  pruneExpiredBuckets,
  recordKey,
  serializeMutation,
  type ReliabilityMetadataStore,
} from './ledger';
import {
  getOutgoingMessageIntent,
  type StoredOutgoingMessageIntent,
} from './outbox-types';

/**
 * A source that tells that a recipient device has a message. `signal-relay`
 * is the same source as `relay`. This release writes `signal-relay`. It
 * reads both values, because a status that SDK 14.3.0 or earlier wrote holds
 * `relay`.
 */
export type StoredDeliverySource = 'relay' | 'signal-relay' | 'e2ee';

/** A source that this release writes. */
export type WrittenDeliverySource = Exclude<StoredDeliverySource, 'relay'>;

/** A source that this release reports to the application. */
export type ReportedDeliverySource = Exclude<StoredDeliverySource, 'relay'>;

/** The source that this release reports for a stored source: `relay` reads as `signal-relay`. */
export function reportedDeliverySource(source: StoredDeliverySource): ReportedDeliverySource {
  return source === 'relay' ? 'signal-relay' : source;
}

/** The delivery of one message to one recipient device. */
export interface StoredDeviceDelivery {
  /** Each source of the delivery, once, in the order of arrival. */
  sources: StoredDeliverySource[];
  /** The time of the first source, in epoch milliseconds. */
  deliveredAt: number;
  /** The number of leading `sources` that the client announced. */
  announced: number;
}

/** The delivery status of one outgoing message, by recipient user and device. */
export interface StoredDeliveryStatus {
  clientMessageId: string;
  /** The creation time of the intent. The status expires with the intent. */
  createdAt: number;
  devices: Record<string, Record<string, StoredDeviceDelivery>>;
}

/**
 * Read and change the delivery status of one outgoing message in one
 * serialized step. The step also reads the outbox intent, so an intent that
 * completes during a receipt is seen by either the receipt or the next
 * step. `update` changes `status` in place. A changed status is written.
 * Resolves to undefined, and changes nothing, when no intent of this client
 * message ID counts.
 */
export async function updateDeliveryStatus<T>(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  update: (status: StoredDeliveryStatus, intent: StoredOutgoingMessageIntent) => T,
  now = Date.now()
): Promise<T | undefined> {
  return serializeMutation(store, async () => {
    const intent = await getOutgoingMessageIntent(store, clientMessageId, now);
    if (!intent) return undefined;
    const key = recordKey('delivery-status', clientMessageId);
    const stored = parseJson<StoredDeliveryStatus | null>(await store.getMetadata(key), null);
    const status: StoredDeliveryStatus =
      stored && stored.createdAt === intent.createdAt
        ? stored
        : { clientMessageId, createdAt: intent.createdAt, devices: {} };
    const before = JSON.stringify(status);
    const value = update(status, intent);
    if (JSON.stringify(status) !== before) {
      const retainedDays = await pruneExpiredBuckets(store, 'delivery-status', now);
      await store.setMetadata(key, JSON.stringify(status));
      await indexRecord(store, 'delivery-status', clientMessageId, status.createdAt, retainedDays);
    }
    return value;
  });
}
