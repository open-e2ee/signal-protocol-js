/**
 * Shared day-bucketed reliability ledger primitives, metadata key prefixes,
 * TTL constants, and serialized CAS indexing helpers.
 */

import type { SignalProtocolLocalStore } from '../../../types';
import {
  casUpdateMetadataJson,
  serializeReliabilityMutation,
} from '../reliability-locks';

export const OUTBOX_PREFIX = 'reliability:exact-ciphertext-outbox:v2';
export const INCOMING_PREFIX = 'reliability:processed-envelopes:v2';
export const RETRY_REQUESTED_PREFIX = 'reliability:retry-requested:v3';
export const RETRY_RESEND_PREFIX = 'reliability:retry-resend:v1';
export const RETRY_FAMILY_PREFIX = 'reliability:retry-family:v1';
export const SENT_TIMESTAMP_PREFIX = 'reliability:sent-timestamps:v1';
export const DELIVERY_STATUS_PREFIX = 'reliability:delivery-status:v1';
export const RECEIVED_TIMESTAMP_V2_PREFIX = 'reliability:received-timestamps:v2';
/** The prefix of the SDK 13.x received-message records. Only the rewrite step reads it. */
export const RECEIVED_TIMESTAMP_V1_PREFIX = 'reliability:received-timestamps:v1';
export const DAY_MS = 24 * 60 * 60 * 1_000;

export const RELIABILITY_RECORD_TTL_MS = 30 * DAY_MS;

/**
 * The posting window of an outgoing intent. No request of the intent starts
 * at or after `outgoingMessageDeadlineAt`.
 */
export const OUTGOING_POSTING_WINDOW_MS = DAY_MS;

/**
 * The lifetime of the retry-request and retry-family records of the
 * requester, and of a fulfilled processed-envelope record. Two bounds set
 * it. A sender refuses a retry request for a message older than
 * `RELIABILITY_RECORD_TTL_MS`, so its last resend post comes at most that
 * long after the failure. The Relay keeps a post for at most
 * `RELIABILITY_RECORD_TTL_MS`, so a resend can arrive up to twice that
 * time after the failure.
 */
export const RETRY_REQUESTER_RECORD_TTL_MS = 2 * RELIABILITY_RECORD_TTL_MS;

/**
 * The time from the first failure of a retry request to its end: 14 days,
 * the default retention of resendable content of a sender,
 * `RESENDABLE_CONTENT_RETENTION_MS`. A request whose content did not come
 * at this time ends with the class that `deadlineTerminalClass` gives.
 */
export const RETRY_REQUEST_DEADLINE_MS = 14 * DAY_MS;

/**
 * The posting window of a retry request: 24 hours from the first failure,
 * `receivedAt`. No post of the request starts at or after
 * `retryRequestPostingDeadlineAt`.
 */
export const RETRY_REQUEST_POSTING_WINDOW_MS = DAY_MS;

export type ReliabilityMetadataStore = Pick<
  SignalProtocolLocalStore,
  'getMetadata' | 'setMetadata' | 'deleteMetadata'
> &
  Partial<Pick<SignalProtocolLocalStore, 'listMetadataKeys' | 'compareAndSetMetadata'>>;
export type LedgerKind =
  | 'outbox'
  | 'incoming'
  | 'retry-requested'
  | 'retry-family'
  | 'retry-resend'
  | 'sent-timestamp'
  | 'delivery-status'
  | 'received-timestamp';

const LEDGER_PREFIXES: Record<LedgerKind, string> = {
  outbox: OUTBOX_PREFIX,
  incoming: INCOMING_PREFIX,
  'retry-requested': RETRY_REQUESTED_PREFIX,
  'retry-family': RETRY_FAMILY_PREFIX,
  'retry-resend': RETRY_RESEND_PREFIX,
  'sent-timestamp': SENT_TIMESTAMP_PREFIX,
  'delivery-status': DELIVERY_STATUS_PREFIX,
  'received-timestamp': RECEIVED_TIMESTAMP_V2_PREFIX,
};

const LEDGER_TTL_MS: Record<LedgerKind, number> = {
  outbox: RELIABILITY_RECORD_TTL_MS,
  incoming: RELIABILITY_RECORD_TTL_MS,
  'retry-requested': RETRY_REQUESTER_RECORD_TTL_MS,
  'retry-family': RETRY_REQUESTER_RECORD_TTL_MS,
  'retry-resend': RELIABILITY_RECORD_TTL_MS,
  'sent-timestamp': RELIABILITY_RECORD_TTL_MS,
  'delivery-status': RELIABILITY_RECORD_TTL_MS,
  // Two bounds: the last manual resend of a sender posts at most
  // RELIABILITY_RECORD_TTL_MS after its intent, and the Relay keeps a post
  // for at most RELIABILITY_RECORD_TTL_MS.
  'received-timestamp': RETRY_REQUESTER_RECORD_TTL_MS,
};

export function prefix(kind: LedgerKind): string {
  return LEDGER_PREFIXES[kind];
}

export function recordKey(kind: LedgerKind, id: string): string {
  return `${prefix(kind)}:record:${encodeURIComponent(id)}`;
}

export function bucketKey(kind: LedgerKind, day: number): string {
  return `${prefix(kind)}:bucket:${day}`;
}

export function manifestKey(kind: LedgerKind): string {
  return `${prefix(kind)}:manifest`;
}

export function dayFor(timestamp: number): number {
  return Math.floor(timestamp / DAY_MS);
}

export function parseJson<T>(value: string | null, fallback: T): T {
  if (value === null) return fallback;
  return JSON.parse(value) as T;
}

export function cloneReliabilityValue<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export async function serializeMutation<T>(
  store: ReliabilityMetadataStore,
  operation: () => Promise<T>
): Promise<T> {
  return serializeReliabilityMutation(store, operation);
}

export async function pruneExpiredBuckets(
  store: ReliabilityMetadataStore,
  kind: LedgerKind,
  now: number,
  shouldKeep?: (id: string, manifest: Set<number>) => Promise<boolean>
): Promise<number[]> {
  const days = parseJson<number[]>(await store.getMetadata(manifestKey(kind)), []);
  const firstRetainedDay = dayFor(now - LEDGER_TTL_MS[kind]);
  const manifest = new Set(days);
  for (const day of days) {
    if (day >= firstRetainedDay) continue;
    const ids = parseJson<string[]>(await store.getMetadata(bucketKey(kind, day)), []);
    for (const id of ids) {
      if (shouldKeep && (await shouldKeep(id, manifest))) continue;
      await store.deleteMetadata(recordKey(kind, id));
    }
    await store.deleteMetadata(bucketKey(kind, day));
  }
  return [...manifest].filter((day) => day >= firstRetainedDay).sort((a, b) => a - b);
}

export async function indexRecord(
  store: ReliabilityMetadataStore,
  kind: LedgerKind,
  id: string,
  timestamp: number,
  retainedDays: number[]
): Promise<void> {
  const day = dayFor(timestamp);
  await casUpdateMetadataJson<string[]>(store, bucketKey(kind, day), [], (ids) =>
    ids.includes(id) ? { value: ids, changed: false } : { value: [...ids, id], changed: true }
  );
  if (!retainedDays.includes(day)) {
    retainedDays.push(day);
    retainedDays.sort((a, b) => a - b);
  }
  await casUpdateMetadataJson<number[]>(store, manifestKey(kind), [], (days) => {
    const merged = Array.from(new Set([...days.filter((d) => retainedDays.includes(d)), ...retainedDays])).sort(
      (a, b) => a - b
    );
    const same = merged.length === days.length && merged.every((d, i) => d === days[i]);
    return { value: merged, changed: !same };
  });
}

/** Remove one record ID from the bucket of its day, and the empty bucket from the manifest. */
export async function unindexRecord(
  store: ReliabilityMetadataStore,
  kind: LedgerKind,
  id: string,
  timestamp: number
): Promise<void> {
  const day = dayFor(timestamp);
  let emptied = false;
  await casUpdateMetadataJson<string[]>(store, bucketKey(kind, day), [], (ids) => {
    const next = ids.filter((candidate) => candidate !== id);
    emptied = next.length === 0;
    return { value: emptied ? null : next, changed: true };
  });
  if (!emptied) return;
  await casUpdateMetadataJson<number[]>(store, manifestKey(kind), [], (days) => {
    const next = days.filter((retainedDay) => retainedDay !== day);
    return { value: next, changed: next.length !== days.length };
  });
}
