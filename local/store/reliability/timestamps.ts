/**
 * Sent-timestamp uniqueness reservations, received-timestamp deduplication,
 * and v1 -> v2 received-timestamp record migration.
 */

import { InvalidSendTimestampError } from '../../../types/errors';
import { defaultSignalProtocolLogger, type Logger } from '../../../logger';
import { createKeyedLocks, withKeyedLock } from '../../../internal/concurrency/keyed-lock';
import { originLockScope } from '../../../internal/concurrency/origin-lock';
import { withReliabilityOriginLock } from '../reliability-locks';
import {
  bucketKey,
  dayFor,
  indexRecord,
  manifestKey,
  parseJson,
  pruneExpiredBuckets,
  RECEIVED_TIMESTAMP_V1_PREFIX,
  recordKey,
  SENT_TIMESTAMP_PREFIX,
  serializeMutation,
  unindexRecord,
  type ReliabilityMetadataStore,
} from './ledger';
import {
  getOutgoingMessageIntent,
  type StoredOutgoingMessageIntent,
} from './outbox-types';

const sendTimestampLocks = createKeyedLocks();

/**
 * Index the client message ID of an intent under its client timestamp,
 * the value by which an E2EE receipt names the message. The index expires
 * with the intent. A second call for the same intent changes no entry. A new
 * send reserved its timestamp with `reserveSendTimestamp` before this call,
 * so the entry already holds the ID, and this call deletes the pending
 * marker of the reservation. Every read and write of the entry, its bucket,
 * its manifest and the marker runs under the send timestamp lock, so a
 * reservation in another tab does not write over it.
 *
 * With `writeIntent`, the call writes a new intent under the same lock.
 * When the intent has no pending marker for its timestamp, and the entry
 * holds a different ID and not this one, a later send took the timestamp
 * of this send as an orphan. The call then throws `InvalidSendTimestampError`
 * with the reason `already_used` and writes no intent, so the device never
 * posts two messages with one timestamp.
 *
 * @throws {InvalidSendTimestampError} when a later send took the timestamp
 *   of the new intent
 */
export async function indexSentTimestamp(
  store: ReliabilityMetadataStore,
  intent: StoredOutgoingMessageIntent,
  now: number,
  writeIntent?: () => Promise<void>
): Promise<void> {
  await withSendTimestampLock(store, async () => {
    const retainedDays = await pruneExpiredBuckets(store, 'sent-timestamp', now);
    const id = String(intent.clientTimestamp);
    const key = recordKey('sent-timestamp', id);
    const clientMessageIds = parseJson<string[]>(await store.getMetadata(key), []);
    const held = clientMessageIds.includes(intent.clientMessageId);
    const pending = await pendingSendTimestamp(store, intent.clientMessageId);
    const ownsPending = pending?.timestamp === intent.clientTimestamp;
    if (writeIntent) {
      if (!ownsPending && !held && clientMessageIds.length > 0) {
        throw new InvalidSendTimestampError(intent.clientTimestamp, 'already_used');
      }
      await writeIntent();
    }
    if (!held) {
      clientMessageIds.push(intent.clientMessageId);
      await store.setMetadata(key, JSON.stringify(clientMessageIds));
    }
    if (ownsPending) await store.deleteMetadata(pendingSendTimestampKey(intent.clientMessageId));
    await indexRecord(store, 'sent-timestamp', id, intent.createdAt, retainedDays);
  });
}

/**
 * The pending marker of a reservation: the reservation has no intent yet.
 * The marker holds the reserved timestamp, so a marker of an earlier
 * reservation of the same ID does not count for another timestamp.
 */
interface PendingSendTimestamp {
  /** The SDK clock at the reservation. */
  readonly reservedAt: number;
  /** The reserved client timestamp. */
  readonly timestamp: number;
}

/** The key of the pending marker of one client message ID. */
function pendingSendTimestampKey(clientMessageId: string): string {
  return `${SENT_TIMESTAMP_PREFIX}:pending:${encodeURIComponent(clientMessageId)}`;
}

async function pendingSendTimestamp(
  store: ReliabilityMetadataStore,
  clientMessageId: string
): Promise<PendingSendTimestamp | null> {
  return parseJson<PendingSendTimestamp | null>(
    await store.getMetadata(pendingSendTimestampKey(clientMessageId)),
    null
  );
}

/**
 * The state of a different ID in the entry of a requested timestamp.
 *
 * - `committed`: a retained intent with this timestamp owns the ID, or the
 *   ID has no pending marker for this timestamp.
 * - `in-flight`: the pending marker is younger than the grace period.
 * - `orphan`: the pending marker is as old as the grace period or older, and
 *   no intent with this timestamp exists. The reservation does not count.
 */
async function sendTimestampHolderState(
  store: ReliabilityMetadataStore,
  pending: PendingSendTimestamp | null,
  clientMessageId: string,
  timestamp: number,
  grace: number,
  now: number
): Promise<'committed' | 'in-flight' | 'orphan'> {
  if (pending?.timestamp !== timestamp) return 'committed';
  const intent = await getOutgoingMessageIntent(store, clientMessageId, now);
  if (intent?.clientTimestamp === timestamp) return 'committed';
  return now - pending.reservedAt < grace ? 'in-flight' : 'orphan';
}

/**
 * Run `operation` under the send timestamp lock of one store. When
 * `navigator.locks.request` exists and the store sets `storeIdentity`, the
 * lock is the Web Lock `open-e2ee:send-timestamp:<store identity>`, so the
 * tabs, workers and threads of one origin that share the store share it.
 * Otherwise it is an in-process lock keyed by the store object.
 *
 * The lock is a leaf lock: `operation` reads and writes store metadata only,
 * and takes no other lock of the SDK. A caller can hold the intent lock or
 * the mutation queue of the store when it takes this lock, never the reverse.
 */
function withSendTimestampLock<T>(
  store: ReliabilityMetadataStore,
  operation: () => Promise<T>
): Promise<T> {
  const scope = originLockScope(store);
  if (scope !== null) return withReliabilityOriginLock(`open-e2ee:send-timestamp:${scope}`, operation);
  return withKeyedLock(sendTimestampLocks, store, 'send-timestamp', operation);
}

/** A request to reserve the client timestamp of a new send. */
export interface SendTimestampRequest {
  /** The intent that the timestamp is for. */
  readonly clientMessageId: string;
  /** The timestamp to reserve, or the first candidate for `sdk-clock`. */
  readonly timestamp: number;
  /**
   * `sdk-clock` when the SDK read the timestamp from its clock: a timestamp
   * of a different send moves it to the next free millisecond. `caller` when
   * the application gave it: a timestamp of a different send refuses it.
   */
  readonly origin: 'sdk-clock' | 'caller';
  /** The latest timestamp that a move to a free millisecond can reach. */
  readonly latest: number;
  /**
   * The grace period of a pending reservation, in milliseconds. A
   * reservation of a different ID with no intent that is this old or older
   * is an orphan, and does not hold its timestamp.
   */
  readonly grace: number;
}

/**
 * The result of a send timestamp reservation.
 *
 * - `reserved`: this call wrote the ID into the entry of `timestamp`.
 * - `reused`: the entry of `timestamp` already held the ID.
 * - `used`: the entry of the caller timestamp holds a different send only.
 * - `past-latest`: the next free millisecond, `timestamp`, is after `latest`.
 */
export type SendTimestampReservation =
  | { readonly kind: 'reserved'; readonly timestamp: number; readonly reservedAt: number }
  | { readonly kind: 'reused'; readonly timestamp: number; readonly reservedAt: number }
  | { readonly kind: 'used'; readonly timestamp: number }
  | { readonly kind: 'past-latest'; readonly timestamp: number };

/**
 * Reserve the client timestamp of a new send, so that each send timestamp is
 * unique per sender device. The reservation is the ID of the intent in the
 * sent-timestamp entry of the timestamp, the entry that a receipt reads, and
 * a pending marker of the ID with the time of the reservation. A new send
 * reserves its timestamp before it writes its intent and before it posts
 * anything. The intent write deletes the marker. The entry expires as the
 * entry of an intent does, and a new send accepts a caller timestamp at most
 * 24 hours old, so the entries hold every timestamp that a new send can
 * repeat.
 *
 * An entry that holds the ID is a reuse, so a retry of the same intent gets
 * its timestamp again, and a pending reuse gets a new reservation time. An
 * entry that a 13.x send wrote can hold several IDs. Each other ID in the
 * entry is committed, in flight or an orphan (see `sendTimestampHolderState`).
 * A committed or an in-flight ID makes the timestamp taken. The call removes
 * each orphan from the entry and deletes its marker, so a reservation that a
 * crash left before its intent write holds its timestamp only for the grace
 * period.
 *
 * A new reservation of the ID at another timestamp also removes the ID from
 * the entry of its earlier pending marker, unless a stored intent of the ID
 * has that timestamp. A send that stopped before its intent write and that a
 * retry with no timestamp reserves again leaves that earlier reservation.
 *
 * The read, the check and the write run under the send timestamp lock, so
 * two tabs on one store do not reserve one timestamp.
 */
export async function reserveSendTimestamp(
  store: ReliabilityMetadataStore,
  request: SendTimestampRequest,
  now = Date.now()
): Promise<SendTimestampReservation> {
  return withSendTimestampLock(store, async () => {
      let retainedDays = await pruneExpiredBuckets(store, 'sent-timestamp', now);
      const markerKey = pendingSendTimestampKey(request.clientMessageId);
      let timestamp = request.timestamp;
      for (;;) {
        const id = String(timestamp);
        const key = recordKey('sent-timestamp', id);
        const clientMessageIds = parseJson<string[]>(await store.getMetadata(key), []);
        if (clientMessageIds.includes(request.clientMessageId)) {
          const pending = await pendingSendTimestamp(store, request.clientMessageId);
          if (pending?.timestamp === timestamp && pending.reservedAt < now) {
            await store.setMetadata(markerKey, JSON.stringify({ reservedAt: now, timestamp }));
          }
          return { kind: 'reused', timestamp, reservedAt: now };
        }
        const orphans: { clientMessageId: string; reservedAt: number }[] = [];
        let taken = false;
        for (const holder of clientMessageIds) {
          const pending = await pendingSendTimestamp(store, holder);
          const state = await sendTimestampHolderState(
            store,
            pending,
            holder,
            timestamp,
            request.grace,
            now
          );
          if (state !== 'orphan') {
            taken = true;
            break;
          }
          orphans.push({ clientMessageId: holder, reservedAt: pending!.reservedAt });
        }
        if (!taken) {
          // The new marker writes over the earlier marker of this ID, so the
          // earlier reservation goes first. A stored intent with its
          // timestamp owns it, and a replay of the intent reuses it.
          let unindexed = false;
          const earlier = await pendingSendTimestamp(store, request.clientMessageId);
          if (earlier !== null && earlier.timestamp !== timestamp) {
            const intent = await getOutgoingMessageIntent(store, request.clientMessageId, now);
            if (intent?.clientTimestamp !== earlier.timestamp) {
              unindexed = await removeSentTimestampId(store, request.clientMessageId, earlier);
            }
          }
          // An ID is never in an entry without its marker before its intent
          // write: the marker goes before the entry that adds the ID, and the
          // entry that removes the orphans goes before their marker deletes.
          // A stop between the writes leaves only a stale marker.
          await store.setMetadata(markerKey, JSON.stringify({ reservedAt: now, timestamp }));
          await store.setMetadata(key, JSON.stringify([request.clientMessageId]));
          for (const orphan of orphans) {
            await store.deleteMetadata(pendingSendTimestampKey(orphan.clientMessageId));
            await unindexRecord(store, 'sent-timestamp', id, orphan.reservedAt);
          }
          if (unindexed || orphans.length > 0) {
            // The removal can delete a bucket and its day in the manifest.
            const manifest = parseJson<number[]>(
              await store.getMetadata(manifestKey('sent-timestamp')),
              []
            );
            retainedDays = retainedDays.filter((day) => manifest.includes(day));
          }
          await indexRecord(store, 'sent-timestamp', id, now, retainedDays);
          return { kind: 'reserved', timestamp, reservedAt: now };
        }
        if (request.origin === 'caller') return { kind: 'used', timestamp };
        timestamp += 1;
        if (timestamp > request.latest) return { kind: 'past-latest', timestamp };
      }
    });
}

/**
 * Remove one ID from the sent-timestamp entry of `reservation.timestamp`.
 * The call deletes the entry and its index record when no ID remains.
 *
 * @returns True when the call removed the index record of the entry.
 */
async function removeSentTimestampId(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  reservation: { readonly timestamp: number; readonly reservedAt: number }
): Promise<boolean> {
  const id = String(reservation.timestamp);
  const key = recordKey('sent-timestamp', id);
  const clientMessageIds = parseJson<string[]>(await store.getMetadata(key), []);
  const remaining = clientMessageIds.filter((candidate) => candidate !== clientMessageId);
  if (remaining.length === clientMessageIds.length) return false;
  if (remaining.length > 0) {
    await store.setMetadata(key, JSON.stringify(remaining));
    return false;
  }
  await store.deleteMetadata(key);
  await unindexRecord(store, 'sent-timestamp', id, reservation.reservedAt);
  return true;
}

/**
 * Remove the reservation of a send that failed before its intent write. A
 * retained intent with this ID and timestamp owns the reservation, so the
 * call then changes nothing. The call removes the ID from the entry, deletes
 * the entry when no ID remains, and then deletes the pending marker of the
 * reservation. The marker delete is the last write: when an earlier write
 * fails, the marker stays, and the ID is an orphan after the grace period.
 * Without the marker, the ID would be committed for the life of the entry.
 */
export async function releaseSendTimestamp(
  store: ReliabilityMetadataStore,
  reservation: { readonly clientMessageId: string; readonly timestamp: number; readonly reservedAt: number },
  now = Date.now()
): Promise<void> {
  await withSendTimestampLock(store, async () => {
    const intent = await getOutgoingMessageIntent(store, reservation.clientMessageId, now);
    if (intent?.clientTimestamp === reservation.timestamp) return;
    await removeSentTimestampId(store, reservation.clientMessageId, reservation);
    const pending = await pendingSendTimestamp(store, reservation.clientMessageId);
    if (pending?.timestamp === reservation.timestamp) {
      await store.deleteMetadata(pendingSendTimestampKey(reservation.clientMessageId));
    }
  });
}

/**
 * The client message IDs of the intents with this client timestamp. More
 * than one intent can have the same timestamp, so the caller matches the
 * recipient.
 */
export async function getSentClientMessageIds(
  store: ReliabilityMetadataStore,
  clientTimestamp: number
): Promise<string[]> {
  return parseJson<string[]>(
    await store.getMetadata(recordKey('sent-timestamp', String(clientTimestamp))),
    []
  );
}

/**
 * The key of one received message: its sender user and its content
 * timestamp. A manual resend of a sender has a new envelope ID and keeps the
 * content timestamp, so the key finds a copy that the envelope ID does not.
 * The recipient keeps the first message of a key and drops a later message
 * with the same key, from any device of the sender, with no notice. Each
 * send timestamp is unique per sender device, so only two devices of one
 * sender that send in the same millisecond share a key. The record of a key
 * expires after `RETRY_REQUESTER_RECORD_TTL_MS`: a sender posts its last
 * manual resend at most `RELIABILITY_RECORD_TTL_MS` after the intent, and
 * the Relay keeps a post for at most `RELIABILITY_RECORD_TTL_MS`.
 */
export interface ReceivedMessageKey {
  readonly senderUserId: string;
  /** The content timestamp of the message. */
  readonly timestamp: number;
}

/**
 * The record ID of one received message. The ID reads only the sender user
 * and the timestamp, so an SDK 13.x key with more fields gives the same ID.
 */
function receivedMessageId(key: ReceivedMessageKey): string {
  return JSON.stringify([key.senderUserId, key.timestamp]);
}

/**
 * True when the local device processed a message with this key. The record
 * expires after `RETRY_REQUESTER_RECORD_TTL_MS`.
 */
export async function hasReceivedTimestamp(
  store: ReliabilityMetadataStore,
  key: ReceivedMessageKey
): Promise<boolean> {
  const value = await store.getMetadata(recordKey('received-timestamp', receivedMessageId(key)));
  return value !== null;
}

/** Write the record of one received message. The caller serializes the write. */
export async function writeReceivedTimestamp(
  store: ReliabilityMetadataStore,
  key: ReceivedMessageKey,
  now: number
): Promise<void> {
  const retainedDays = await pruneExpiredBuckets(store, 'received-timestamp', now);
  const id = receivedMessageId(key);
  await store.setMetadata(recordKey('received-timestamp', id), JSON.stringify({ receivedAt: now }));
  await indexRecord(store, 'received-timestamp', id, now, retainedDays);
}

/**
 * Record that the local device processed a message with this key. The
 * record expires after `RETRY_REQUESTER_RECORD_TTL_MS`. A receive that completes
 * its record writes the key with `completeReceiveRecord` instead.
 */
export async function recordReceivedTimestamp(
  store: ReliabilityMetadataStore,
  key: ReceivedMessageKey,
  now = Date.now()
): Promise<void> {
  await serializeMutation(store, () => writeReceivedTimestamp(store, key, now));
}

/** The counts of one received-timestamp record rewrite. */
interface ReceivedTimestampRewrite {
  /** The v1 records that the step wrote under the current prefix. */
  rewritten: number;
  /** The rewritten records whose key already had a record under the current prefix. */
  merged: number;
  /** The v1 records whose ID or value does not parse. The step deletes them. */
  malformed: number;
}

/**
 * Move each SDK 13.x received-message record to the current prefix, under
 * the key `[senderUserId, timestamp]`, and delete the v1 keys.
 *
 * A v1 record ID is `[senderUserId, senderDeviceId, timestamp, digest]`.
 * The step writes one record for each sender user and timestamp, with the
 * earliest `receivedAt` of the v1 records and of a record that the current
 * prefix already holds for the key. It indexes each record under the day of
 * that time, so the current ledger prunes it after
 * `RETRY_REQUESTER_RECORD_TTL_MS`. A v1 record whose ID or value does not
 * parse is deleted and counted, and does not stop the step.
 *
 * The v1 manifest is the marker: with no v1 manifest, the step writes
 * nothing. The step deletes the v1 records of a bucket, then that bucket,
 * and the v1 manifest after every bucket. A stop before the manifest delete
 * runs the whole step again at the next start. That run merges into the
 * records that the stopped run wrote, so each key keeps one record with the
 * earliest `receivedAt`.
 *
 * The whole step, the read of the v1 manifest included, runs under one lock.
 * When `navigator.locks.request` exists and the store sets `storeIdentity`,
 * the lock is the Web Lock
 * `open-e2ee:received-timestamp-migration:<store identity>`. Otherwise the
 * in-process mutation order of the store is the only lock. The step takes no
 * other lock while it holds this one. A step that rewrote at least one record
 * logs one line with its counts.
 */
export async function migrateReceivedTimestampRecords(
  store: ReliabilityMetadataStore,
  logger: Pick<Required<Logger>, 'info'> = defaultSignalProtocolLogger
): Promise<void> {
  const scope = originLockScope(store);
  const counts =
    scope !== null
      ? await withReliabilityOriginLock(`open-e2ee:received-timestamp-migration:${scope}`, () =>
          moveReceivedTimestampRecords(store)
        )
      : await moveReceivedTimestampRecords(store);
  if (counts !== null && counts.rewritten > 0) {
    logger.info('Rewrote received-timestamp records', { category: 'KeyStorage', data: counts });
  }
}

/**
 * The v1 record ID `[senderUserId, senderDeviceId, timestamp, digest]` as
 * the current key, or null for an ID that does not parse into four fields.
 */
function parseV1ReceivedMessageId(id: string): ReceivedMessageKey | null {
  let fields: unknown;
  try {
    fields = JSON.parse(id);
  } catch {
    return null;
  }
  if (!Array.isArray(fields) || fields.length !== 4) return null;
  const [senderUserId, senderDeviceId, timestamp, digest] = fields as unknown[];
  if (
    typeof senderUserId !== 'string' ||
    senderUserId === '' ||
    !Number.isSafeInteger(senderDeviceId) ||
    typeof timestamp !== 'number' ||
    !Number.isFinite(timestamp) ||
    typeof digest !== 'string'
  ) {
    return null;
  }
  return { senderUserId, timestamp };
}

/** The `receivedAt` of one stored received-message record, or null for a value that does not parse. */
function parseReceivedAt(value: string | null): number | null {
  if (value === null) return null;
  try {
    const { receivedAt } = JSON.parse(value) as { receivedAt?: unknown };
    return typeof receivedAt === 'number' && Number.isFinite(receivedAt) ? receivedAt : null;
  } catch {
    return null;
  }
}

/**
 * The body of `migrateReceivedTimestampRecords`, which its caller runs under
 * the migration lock. Resolves to null when the store has no v1 manifest.
 *
 * The step works one v1 day bucket at a time, so its store operations grow
 * linearly with the v1 records. For each bucket it reads each v1 record
 * once and merges the records of one key to the earliest `receivedAt`. It
 * then reads and writes the current record of each key once, reads and
 * writes the current bucket of each affected day once, and writes the
 * current manifest once. Only then does it delete the v1 records and the v1
 * bucket. A stop before those deletes leaves the v1 records, and the next run
 * merges them again into the same current records.
 */
async function moveReceivedTimestampRecords(
  store: ReliabilityMetadataStore
): Promise<ReceivedTimestampRewrite | null> {
  const v1ManifestKey = `${RECEIVED_TIMESTAMP_V1_PREFIX}:manifest`;
  const manifest = await store.getMetadata(v1ManifestKey);
  if (manifest === null) return null;
  return serializeMutation(store, async () => {
    const counts: ReceivedTimestampRewrite = { rewritten: 0, merged: 0, malformed: 0 };
    const retainedDays = parseJson<number[]>(
      await store.getMetadata(manifestKey('received-timestamp')),
      []
    );
    for (const day of parseJson<number[]>(manifest, [])) {
      const v1BucketKey = `${RECEIVED_TIMESTAMP_V1_PREFIX}:bucket:${day}`;
      const v1Ids = parseJson<string[]>(await store.getMetadata(v1BucketKey), []);
      const v1RecordKeys = v1Ids.map((v1Id) => ({
        v1Id,
        key: `${RECEIVED_TIMESTAMP_V1_PREFIX}:record:${encodeURIComponent(v1Id)}`,
      }));
      // The earliest v1 receivedAt of each current ID, and its number of v1 records.
      const merges = new Map<string, { receivedAt: number; records: number }>();
      for (const { v1Id, key: v1RecordKey } of v1RecordKeys) {
        const value = await store.getMetadata(v1RecordKey);
        const key = parseV1ReceivedMessageId(v1Id);
        const v1ReceivedAt = parseReceivedAt(value);
        if (key === null || (value !== null && v1ReceivedAt === null)) {
          counts.malformed += 1;
          continue;
        }
        // A null value is a record that a stopped run already deleted.
        if (v1ReceivedAt === null) continue;
        const id = receivedMessageId(key);
        const merge = merges.get(id);
        merges.set(id, {
          receivedAt: merge === undefined ? v1ReceivedAt : Math.min(merge.receivedAt, v1ReceivedAt),
          records: (merge?.records ?? 0) + 1,
        });
      }
      const idsByDay = new Map<number, string[]>();
      for (const [id, merge] of merges) {
        const key = recordKey('received-timestamp', id);
        const current = parseReceivedAt(await store.getMetadata(key));
        const receivedAt =
          current === null ? merge.receivedAt : Math.min(current, merge.receivedAt);
        await store.setMetadata(key, JSON.stringify({ receivedAt }));
        const ids = idsByDay.get(dayFor(receivedAt));
        if (ids === undefined) idsByDay.set(dayFor(receivedAt), [id]);
        else ids.push(id);
        counts.rewritten += merge.records;
        // Each v1 record merges into a current record, except the first v1
        // record of a key that had no current record.
        counts.merged += current === null ? merge.records - 1 : merge.records;
      }
      let manifestChanged = false;
      for (const [v2Day, ids] of idsByDay) {
        const dayKey = bucketKey('received-timestamp', v2Day);
        const indexed = parseJson<string[]>(await store.getMetadata(dayKey), []);
        const present = new Set(indexed);
        const added = ids.filter((id) => !present.has(id));
        if (added.length > 0) {
          await store.setMetadata(dayKey, JSON.stringify([...indexed, ...added]));
        }
        if (!retainedDays.includes(v2Day)) {
          retainedDays.push(v2Day);
          manifestChanged = true;
        }
      }
      if (manifestChanged) {
        retainedDays.sort((a, b) => a - b);
        await store.setMetadata(manifestKey('received-timestamp'), JSON.stringify(retainedDays));
      }
      for (const { key: v1RecordKey } of v1RecordKeys) await store.deleteMetadata(v1RecordKey);
      await store.deleteMetadata(v1BucketKey);
    }
    await store.deleteMetadata(v1ManifestKey);
    return counts;
  });
}
