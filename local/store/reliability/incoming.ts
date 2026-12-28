/**
 * Processed-envelope deduplication ledger and atomic receive-work completion.
 */

import type { SignalProtocolLocalStore } from '../../../types';
import { withProcessedEnvelopeOriginLock } from '../reliability-locks';
import {
  dayFor,
  indexRecord,
  pruneExpiredBuckets,
  recordKey,
  RELIABILITY_RECORD_TTL_MS,
  RETRY_REQUESTER_RECORD_TTL_MS,
  serializeMutation,
  unindexRecord,
  type ReliabilityMetadataStore,
} from './ledger';
import {
  writeReceivedTimestamp,
  type ReceivedMessageKey,
} from './timestamps';

export async function withProcessedEnvelopeLock<T>(
  store: ReliabilityMetadataStore,
  envelopeId: string,
  operation: () => Promise<T>
): Promise<T> {
  return withProcessedEnvelopeOriginLock(store, envelopeId, operation);
}

/** The record of one envelope ID that the local device processed. */
export interface ProcessedEnvelope {
  /** The time of the processing. The record expires from this time. */
  processedAt: number;
  /** The fingerprint of the processed envelope. */
  fingerprint?: string;
  /**
   * True when the application got the content of this failed envelope,
   * from the envelope itself or from a resend. The requester then drops
   * each later member of its retry family.
   */
  fulfilled?: true;
  /**
   * True when the application finished the content of this failed envelope:
   * the receive record of its resend completed. `onDeliveryRecovered` waits
   * for this fact, not for `fulfilled`.
   */
  completed?: true;
  /**
   * The end of a receive record that the application never got: `denied`
   * after a refusal, `expired` after 30 days of waiting or after
   * `discardPendingReceive`.
   */
  outcome?: ProcessedEnvelopeOutcome;
}

/** The end of a receive record that the application never got. */
export type ProcessedEnvelopeOutcome = 'denied' | 'expired';

/** The fields of one processed-envelope write. */
export interface ProcessedEnvelopeWrite {
  envelopeId: string;
  fingerprint?: string;
  fulfilled?: true;
  completed?: true;
  outcome?: ProcessedEnvelopeOutcome;
}

/** The record of one received message, written with the completion of its receive. */
export interface ReceivedTimestampWrite {
  receivedMessage: ReceivedMessageKey;
}

/** One write of a receive completion. */
export type ReceiveCompletionWrite = ProcessedEnvelopeWrite | ReceivedTimestampWrite;

/** The lifetime of one processed-envelope record. */
function processedEnvelopeTtl(record: ProcessedEnvelope): number {
  return record.fulfilled || record.completed
    ? RETRY_REQUESTER_RECORD_TTL_MS
    : RELIABILITY_RECORD_TTL_MS;
}

/**
 * The time that the incoming ledger indexes one record at. The ledger
 * prunes a day after `RELIABILITY_RECORD_TTL_MS`, so a fulfilled record
 * goes to a later day and lives for `RETRY_REQUESTER_RECORD_TTL_MS`.
 */
function processedEnvelopeIndexTime(record: ProcessedEnvelope): number {
  return record.processedAt + processedEnvelopeTtl(record) - RELIABILITY_RECORD_TTL_MS;
}

async function readProcessedEnvelope(
  store: ReliabilityMetadataStore,
  envelopeId: string
): Promise<ProcessedEnvelope | null> {
  const value = await store.getMetadata(recordKey('incoming', envelopeId));
  if (value === null) return null;
  const { processedAt, fingerprint, fulfilled, completed, outcome } = JSON.parse(value);
  if (
    !Number.isFinite(processedAt) ||
    (fingerprint !== undefined && typeof fingerprint !== 'string') ||
    (fulfilled !== undefined && fulfilled !== true) ||
    (completed !== undefined && completed !== true) ||
    (outcome !== undefined && outcome !== 'denied' && outcome !== 'expired')
  ) {
    throw new Error('Corrupt processed-envelope record');
  }
  return {
    processedAt,
    ...(fingerprint !== undefined && { fingerprint }),
    ...(fulfilled === true && { fulfilled }),
    ...(completed === true && { completed }),
    ...(outcome !== undefined && { outcome }),
  };
}

/**
 * Get the processed-envelope record of one envelope ID. A record older
 * than `RELIABILITY_RECORD_TTL_MS` does not count. A fulfilled record
 * counts for `RETRY_REQUESTER_RECORD_TTL_MS`.
 */
export async function getProcessedEnvelope(
  store: ReliabilityMetadataStore,
  envelopeId: string,
  now = Date.now()
): Promise<ProcessedEnvelope | null> {
  const record = await readProcessedEnvelope(store, envelopeId);
  if (record === null) return null;
  if (record.processedAt < now - processedEnvelopeTtl(record)) return null;
  return record;
}

/**
 * Tell whether the local device processed one envelope ID. A record counts
 * for the lifetime that `getProcessedEnvelope` applies.
 */
export async function hasProcessedEnvelope(
  store: ReliabilityMetadataStore,
  envelopeId: string,
  now = Date.now()
): Promise<boolean> {
  return (await getProcessedEnvelope(store, envelopeId, now)) !== null;
}

/**
 * Record that the local device processed one envelope ID. The write keeps
 * the fingerprint, the flags, and the outcome of a record that counts, so a
 * later store for the same ID never clears them.
 *
 * @param fulfilled - True when the application got the content of this
 *   failed envelope. The processed fact and the fulfilled fact are then
 *   one write.
 */
export async function storeProcessedEnvelope(
  store: ReliabilityMetadataStore,
  envelopeId: string,
  processedAt = Date.now(),
  fingerprint?: string,
  fulfilled?: true
): Promise<void> {
  await serializeMutation(store, () =>
    writeProcessedEnvelope(store, processedAt, {
      envelopeId,
      ...(fingerprint !== undefined && { fingerprint }),
      ...(fulfilled && { fulfilled }),
    })
  );
}

/**
 * Write several processed-envelope records in one turn of the mutation
 * queue. A denial with no receive record uses it: the denied outcome and
 * the processed fact of the envelope land together.
 */
export async function writeProcessedEnvelopes(
  store: ReliabilityMetadataStore,
  writes: readonly ProcessedEnvelopeWrite[],
  processedAt = Date.now()
): Promise<void> {
  await serializeMutation(store, async () => {
    for (const write of writes) await writeProcessedEnvelope(store, processedAt, write);
  });
}

/** Write one processed-envelope record. The caller holds the mutation queue. */
async function writeProcessedEnvelope(
  store: ReliabilityMetadataStore,
  processedAt: number,
  write: ProcessedEnvelopeWrite
): Promise<void> {
  const { envelopeId } = write;
  const existing = await readProcessedEnvelope(store, envelopeId);
  const current =
    existing && existing.processedAt >= processedAt - processedEnvelopeTtl(existing)
      ? existing
      : null;
  const keptFingerprint = write.fingerprint ?? current?.fingerprint;
  const keptOutcome = write.outcome ?? current?.outcome;
  const record: ProcessedEnvelope = {
    processedAt,
    ...(keptFingerprint !== undefined && { fingerprint: keptFingerprint }),
    ...((write.fulfilled || current?.fulfilled) && { fulfilled: true as const }),
    ...((write.completed || current?.completed) && { completed: true as const }),
    ...(keptOutcome !== undefined && { outcome: keptOutcome }),
  };
  const indexTime = processedEnvelopeIndexTime(record);
  const retainedDays = await pruneExpiredBuckets(store, 'incoming', processedAt);
  await store.setMetadata(recordKey('incoming', envelopeId), JSON.stringify(record));
  await indexRecord(store, 'incoming', envelopeId, indexTime, retainedDays);
  // The bucket of the earlier record would prune the new record early.
  if (existing) {
    const existingIndexTime = processedEnvelopeIndexTime(existing);
    if (dayFor(existingIndexTime) !== dayFor(indexTime)) {
      await unindexRecord(store, 'incoming', envelopeId, existingIndexTime);
    }
  }
}

/**
 * Complete one receive record: delete it and write its processed-envelope
 * records and the record of its received message in one atomic store write.
 * The writes run against a buffer over the store, so the ledger index and the
 * records commit with the delete or not at all.
 *
 * @returns False, with nothing written, when the stored revision of the
 *   receive record is not `expectedRevision`.
 */
export async function completeReceiveRecord(
  store: ReliabilityMetadataStore & Pick<SignalProtocolLocalStore, 'completeReceiveWork'>,
  workId: string,
  expectedRevision: number,
  writes: readonly ReceiveCompletionWrite[],
  processedAt = Date.now()
): Promise<boolean> {
  return serializeMutation(store, async () => {
    const buffer = new Map<string, string | null>();
    const buffered: ReliabilityMetadataStore = {
      getMetadata: async (key) => (buffer.has(key) ? buffer.get(key)! : store.getMetadata(key)),
      setMetadata: async (key, value) => {
        buffer.set(key, value);
      },
      deleteMetadata: async (key) => {
        buffer.set(key, null);
      },
    };
    for (const write of writes) {
      if ('receivedMessage' in write) {
        await writeReceivedTimestamp(buffered, write.receivedMessage, processedAt);
      } else {
        await writeProcessedEnvelope(buffered, processedAt, write);
      }
    }
    return store.completeReceiveWork(
      workId,
      expectedRevision,
      [...buffer].map(([key, value]) => ({ key, value }))
    );
  });
}
