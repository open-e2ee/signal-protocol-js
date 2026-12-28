/**
 * Decryption-failure retry-request ledger, retry family index, v1/v2 -> v3
 * retry-request migrations, and retry-resend tracking.
 */

import type { Envelope } from '../../../remote/signal-relay/types';
import type { ContentHint } from '../../../types/messages';
import { originLockScope } from '../../../internal/concurrency/origin-lock';
import { withReliabilityOriginLock } from '../reliability-locks';
import {
  bucketKey,
  cloneReliabilityValue,
  dayFor,
  indexRecord,
  manifestKey,
  parseJson,
  pruneExpiredBuckets,
  recordKey,
  RELIABILITY_RECORD_TTL_MS,
  RETRY_REQUEST_DEADLINE_MS,
  RETRY_REQUEST_POSTING_WINDOW_MS,
  RETRY_REQUESTER_RECORD_TTL_MS,
  serializeMutation,
  unindexRecord,
  type ReliabilityMetadataStore,
} from './ledger';
import type {
  StoredOutgoingDeviceMessage,
  StoredOutgoingMessageIntent,
} from './outbox-types';

/**
 * The relay gave a failed envelope ID again with other content after the
 * local device stored a retry request for that ID.
 */
export class RetryRequestedEnvelopeChangedError extends Error {
  constructor() {
    super('Relay envelope identity changed after the retry request');
    this.name = 'RetryRequestedEnvelopeChangedError';
  }
}

/**
 * The retry ID shape: a UUID in lowercase hex. The requester makes one
 * retry ID for each retry request record, and every wire ID of that retry
 * family derives from it.
 */
const RETRY_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

/** Tell whether a value has the shape of a retry ID. */
export function isRetryId(value: unknown): value is string {
  return typeof value === 'string' && RETRY_ID.test(value);
}

/**
 * The client message ID of the retry request with one retry ID. The first
 * attempt of that request posts under this ID.
 */
export function retryRequestClientMessageId(retryId: string): string {
  return `${retryId}:retry-request`;
}

/**
 * The resend ID of the content resend for one retry ID. The first attempt of
 * that resend posts under this ID.
 */
export function retryResendClientMessageId(retryId: string): string {
  return `${retryId}:resend`;
}

/**
 * The resend ID of the null message for one retry ID. It is not the content
 * resend ID, so a null message never posts content bytes.
 */
export function retryNullMessageClientMessageId(retryId: string): string {
  return `${retryId}:null`;
}

/**
 * The client message ID of one attempt of a retry request or a retry resend.
 * Attempt 1 posts under the given ID, and attempt `n` posts under
 * `<id>:<n>`. A resend takes the attempt number of the request that it
 * answers. Each attempt ID gets one encryption. When the Relay refuses the
 * stored bytes of an attempt with OPERATION_EXPIRED, the attempt is marked
 * acceptance-unknown, and nothing more posts under its ID.
 */
export function retryAttemptClientMessageId(id: string, attempt: number): string {
  if (!Number.isSafeInteger(attempt) || attempt < 1) {
    throw new Error('A retry attempt is a positive integer');
  }
  return attempt === 1 ? id : `${id}:${attempt}`;
}

const RETRY_FAMILY_ENVELOPE_ID =
  /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):(retry-request|resend|null)(?::([2-9]|[1-9][0-9]+))?$/u;

/**
 * The two IDs that a retry request payload carries: the failed envelope and
 * the retry ID of the request record. The resend and the null message IDs
 * derive from the retry ID and from the attempt number of the request
 * envelope that they answer.
 */
export interface RetryRequestIds {
  /** The Relay message ID of the envelope that the requester could not decrypt. */
  failedEnvelopeId: string;
  /** The retry ID of the request record. */
  retryId: string;
}

/** An envelope ID that one retry ID derives. */
export interface RetryFamilyMember {
  /** The retry ID: the family key on the wire. */
  retryId: string;
  /** The retry request, the content resend or the null message. */
  kind: 'retry-request' | 'resend' | 'null';
  /** The attempt number of the ID, from 1. */
  attempt: number;
}

/**
 * The retry ID, the kind and the attempt number of an envelope whose ID has
 * the shape of a retry attempt: `<retryId>:retry-request[:n]`,
 * `<retryId>:resend[:n]` or `<retryId>:null[:n]`, with `n` from 2. An ID
 * with no `n` is attempt 1. Undefined for any other ID. Only the family
 * index of the requester tells which failed envelope a retry ID names.
 */
export function retryFamilyMember(envelopeId: string): RetryFamilyMember | undefined {
  const match = RETRY_FAMILY_ENVELOPE_ID.exec(envelopeId);
  if (!match) return undefined;
  return {
    retryId: match[1]!,
    kind: match[2] as RetryFamilyMember['kind'],
    attempt: match[3] === undefined ? 1 : Number(match[3]),
  };
}

/**
 * The attempt number of the retry request that a resend or a null message
 * answers, from the request envelope ID. The answer carries this number,
 * so the requester can tell which of its attempts the answer is for.
 * Throws when the ID is not a retry request of the retry ID: the requester
 * makes each request envelope ID, so the sender never answers another ID.
 */
export function retryRequestAttempt(
  target: Pick<RetryResendTarget, 'retryId' | 'requestEnvelopeId'>
): number {
  const member = retryFamilyMember(target.requestEnvelopeId);
  if (member?.kind !== 'retry-request' || member.retryId !== target.retryId) {
    throw new Error('A retry resend answers a retry request of its retry ID');
  }
  return member.attempt;
}

/** A resend or a null message that answers a retry request of the local device. */
export interface ResolvedRetryFamilyMember {
  /** The retry ID of the request record. */
  retryId: string;
  /** The ID of the failed envelope that the request record names. */
  failedEnvelopeId: string;
  /** The content resend or the null message. */
  kind: 'resend' | 'null';
  /** The attempt number of the member ID, from 1. */
  attempt: number;
}

/**
 * Get the failed envelope ID that the family index gives for one retry ID.
 * A record older than `RETRY_REQUESTER_RECORD_TTL_MS` does not count.
 */
export async function getRetryFamily(
  store: ReliabilityMetadataStore,
  retryId: string,
  now = Date.now()
): Promise<string | null> {
  const value = await store.getMetadata(recordKey('retry-family', retryId));
  if (value === null) return null;
  const { failedEnvelopeId, indexedAt } = JSON.parse(value);
  if (!Number.isFinite(indexedAt) || typeof failedEnvelopeId !== 'string') {
    throw new Error('Corrupt retry-family record');
  }
  if (indexedAt < now - RETRY_REQUESTER_RECORD_TTL_MS) return null;
  return failedEnvelopeId;
}

/**
 * Resolve an envelope ID to the request record that it answers. An ID that
 * has the shape of a resend or a null message is a family member only when
 * the family index of the local device holds its retry ID. Any other ID
 * gives undefined, and the envelope is an ordinary envelope.
 *
 * The retry ID does not authenticate a member. The Relay sees it, so the
 * Relay, or a device that works with it, can put it on an envelope from any
 * sender. A resolved member answers its request only when the sender that
 * its decrypt authenticates is the account and the device that the request
 * envelope targets. The receive path binds that sender, and a member from
 * any other sender is an ordinary envelope.
 */
export async function resolveRetryFamilyMember(
  store: ReliabilityMetadataStore,
  envelopeId: string,
  now = Date.now()
): Promise<ResolvedRetryFamilyMember | undefined> {
  const member = retryFamilyMember(envelopeId);
  if (!member || member.kind === 'retry-request') return undefined;
  const failedEnvelopeId = await getRetryFamily(store, member.retryId, now);
  if (failedEnvelopeId === null) return undefined;
  return { retryId: member.retryId, failedEnvelopeId, kind: member.kind, attempt: member.attempt };
}

/**
 * The stored attempt of the retry request for one failed envelope, keyed by
 * the failed envelope ID. A later decrypt failure of that envelope posts
 * this envelope again, so the Relay sees one operation for each attempt. A
 * resend or a null message of the same attempt number that arrives marks
 * the attempt answered. A decrypt failure of a resend or a null message
 * posts the next attempt under the same retry ID when the stored attempt is
 * answered, and posts the stored envelope again when it is not.
 */
export interface StoredRetryRequest {
  /** The ID of the envelope that the local device could not decrypt: the key of the record. */
  failedEnvelopeId: string;
  /** The retry ID of the record. Every attempt of the record uses it. */
  retryId: string;
  /** The number of the stored attempt, from 1. It names the client message ID of its post. */
  attempt: number;
  /** The time of the stored attempt. The record expires from this time. */
  requestedAt: number;
  /** The fingerprint of the failed envelope. */
  fingerprint?: string;
  /**
   * True when a resend or a null message of this attempt number arrived.
   * Each new attempt stores false. The member whose decrypt failure created
   * attempt n is of an earlier attempt number, so its redelivery does not
   * answer attempt n, and its post is a replay.
   */
  answered: boolean;
  /**
   * True when the failed envelope is a sender-key group message. A resend
   * that brings only the sender key then does not give the content of the
   * failed envelope.
   */
  groupMessage?: boolean;
  /**
   * The client message ID of the failed envelope, when its relay delivered
   * one. Every attempt of the record carries it.
   */
  failedClientMessageId?: string;
  /**
   * The raw group ID of the failed envelope, when the local device knows it
   * from the sender key that the message names, from the receive that
   * resolved its group, or from the decrypt that gave its content. A
   * pairwise failure has none. Each later attempt keeps it.
   */
  groupId?: string;
  /**
   * The time when the local device first failed to decrypt the failed
   * envelope. Each later attempt keeps it. The delivery error of the record
   * counts from it.
   */
  receivedAt?: number;
  /**
   * The content hint of the failed envelope, when it named one. It sets
   * when the client reports the delivery error. Each later attempt keeps it.
   */
  contentHint?: ContentHint;
  /** The device that sent the failed envelope. Each later attempt keeps it. */
  failedSender?: { userId: string; deviceId: number };
  /**
   * True after the `onDeliveryError` hook returned for the failed envelope.
   * Each later attempt keeps it, so the hook runs again only when it did not
   * return.
   */
  errorShown?: boolean;
  /**
   * True after the `onDeliveryRecovered` hook returned for the failed
   * envelope. Each later attempt keeps it, so the hook runs again only when
   * it did not return.
   */
  recoveredEmitted?: boolean;
  /**
   * The end of the attempts: the time of attempt 1, which is the first
   * failure, plus `RETRY_REQUEST_DEADLINE_MS`. The failed message timestamp
   * does not change it, and each later attempt keeps it. A request whose
   * content did not come at this time ends with the class that
   * `deadlineTerminalClass` gives. A retry request whose latest attempt the
   * Relay answered or holds ends as `request-expired` and resets no session.
   * A retry request whose latest attempt the Relay did not accept ends as
   * `posting-deadline` and resets the session.
   */
  deadlineAt: number;
  /**
   * The end of the posts: the first failure, `receivedAt`, plus
   * `RETRY_REQUEST_POSTING_WINDOW_MS`. Each later attempt keeps it. No post
   * starts at or after it. A request whose stored attempt is due at this
   * time ends as `posting-deadline`. A request whose attempt the Relay
   * accepted posts nothing more and waits for its deadline. A record that
   * an earlier SDK stored has none, and `retryRequestPostingDeadlineAt`
   * derives it.
   */
  postingDeadlineAt?: number;
  /**
   * The earliest time of the next post of the stored attempt. A new attempt
   * stores its own time, so an attempt whose post a stop or a crash ended
   * stays due. A post that failed with a retryable class sets a later time.
   * A post that the Relay accepts, and a terminal state, clear it. With no
   * value, the Relay holds the attempt, and the record waits for its answer
   * or its deadline.
   */
  nextAttemptAt?: number;
  /** The class of the last post that failed, until a post succeeds. */
  lastFailureClass?: RetryFailureClass;
  /** The conclusive end of the request. No attempt posts after it. */
  terminal?: RetryTerminal;
  /**
   * The request envelope of the stored attempt. Only a request that ended
   * before its first post, as at an exhausted abuse allowance, has none.
   */
  envelope?: Envelope;
  /**
   * The session reset of a `posting-deadline` end. Each step is stored when
   * it ends, so a replay does not do a step again. Only a record whose
   * terminal class is `posting-deadline` has it. An SDK 13.x reset also on
   * `expired-content`, so a `request-expired` record that the migration moved
   * from SDK 13.x can also have it.
   */
  recovery?: RetryTerminalRecovery;
}

/**
 * The posting deadline of a retry request: the stored `postingDeadlineAt`.
 * A record that an earlier SDK stored has none. Its deadline is then the
 * first failure, `receivedAt`, else the time of the stored attempt, plus
 * `RETRY_REQUEST_POSTING_WINDOW_MS`, and at most `deadlineAt`. An earlier
 * SDK can store a `deadlineAt` one day after the first failure, so
 * `deadlineAt` does not give the time of the first failure.
 */
export function retryRequestPostingDeadlineAt(
  record: Pick<StoredRetryRequest, 'deadlineAt' | 'postingDeadlineAt' | 'receivedAt' | 'requestedAt'>
): number {
  if (record.postingDeadlineAt !== undefined) return record.postingDeadlineAt;
  const firstFailureAt = record.receivedAt ?? record.requestedAt;
  return Math.min(record.deadlineAt, firstFailureAt + RETRY_REQUEST_POSTING_WINDOW_MS);
}

/**
 * The terminal class of a retry request at its deadline, `deadlineAt`. The
 * class follows the acceptance state of the latest attempt, the stored
 * attempt:
 *
 * - The Relay answered the latest attempt, `answered`, or holds it, with no
 *   `nextAttemptAt`: `request-expired`. The session does not reset.
 * - The Relay did not accept the latest attempt, which is not answered and
 *   has a `nextAttemptAt`: `posting-deadline`. The posting deadline,
 *   `retryRequestPostingDeadlineAt`, is at most `deadlineAt`, so it has
 *   passed. The session resets, as at each `posting-deadline` end.
 *
 * Both writers of the deadline end use it: the scheduler pass and the post
 * of a retry request.
 */
export function deadlineTerminalClass(
  record: Pick<StoredRetryRequest, 'answered' | 'nextAttemptAt'>
): 'request-expired' | 'posting-deadline' {
  if (record.answered || record.nextAttemptAt === undefined) return 'request-expired';
  return 'posting-deadline';
}

/**
 * The conclusive end of a retry request or a retry resend.
 *
 * - `missing-sender`: the device that sent the failed message is gone, or
 *   it still refuses the request after a refresh of the session with it.
 * - `missing-prekey`: the Relay has no prekey bundle of the requester, so the
 *   sender of the resend cannot start a new session.
 * - `revoked-authority`: the Relay revoked the authority of the post.
 * - `request-expired`: the Relay answered or holds the latest attempt of the
 *   request, and the content did not come before its deadline. The session
 *   does not reset. This class is not the delivery error cause
 *   `request-ended`.
 * - `posting-deadline`: a post of the request was due at or after its
 *   posting deadline, the Relay refused a post with OPERATION_EXPIRED, or
 *   the request got to its deadline and the Relay did not accept its latest
 *   attempt; the session resets.
 * - `attempts-exhausted`: the resend that answered the fifth attempt of the
 *   request, `MAX_RETRY_RESPONSES_PER_MESSAGE`, also failed. The sender
 *   answers no later attempt.
 * - `deletion`: the account of the other device is deleted.
 * - `abuse-allowance-exhausted`: the sender used up its retry allowance.
 * - `membership-refused`: the requester is not a current member of the group
 *   of the content, or the sender has no source of current group membership.
 *   The sender sends no content. Only the answer of a sender ends with it.
 */
export type RetryTerminalClass =
  | 'missing-sender'
  | 'missing-prekey'
  | 'revoked-authority'
  | 'request-expired'
  | 'posting-deadline'
  | 'attempts-exhausted'
  | 'deletion'
  | 'abuse-allowance-exhausted'
  | 'membership-refused';

/**
 * The class of a retry request post that failed and can succeed later.
 * `transport-outage`: the post did not reach the Relay, its answer is
 * unknown, or the Relay marked its refusal `retryable`. `rate-refusal`: a
 * rate limit or a full mailbox refused it.
 */
export type RetryFailureClass = 'transport-outage' | 'rate-refusal';

/** The terminal state of a retry record. */
export interface RetryTerminal {
  class: RetryTerminalClass;
  /** The time of the end. */
  at: number;
  /** True after the `onRetryTerminal` hook returned for this end. */
  emitted: boolean;
}

/**
 * The session reset that the requester did after a request ended as
 * `posting-deadline`. An SDK 13.x reset also on `expired-content`, so a
 * `request-expired` record that the migration moved from SDK 13.x can also
 * have it.
 */
export interface RetryTerminalRecovery {
  /** The user of the device that sent the failed envelope. */
  userId: string;
  /** The device whose session the requester archived. */
  deviceId: number;
  /**
   * `applied`: the failed envelope has a known group, and the requester has
   * a sender key for it. `skipped`: the failed envelope has no known group,
   * or the requester has no sender key for it. With each outcome, the reset
   * deletes the handoff rows of each device of the account in every group.
   */
  senderKey: 'applied' | 'skipped';
  /** The null message to the device. It is absent until that step ends. */
  nullMessage?: RetryTerminalNullMessage;
}

/**
 * The null message of a session reset. `sent`: the Relay accepted it.
 * `limited`: the requester sent one to the device less than
 * `RETRY_TERMINAL_NULL_MESSAGE_INTERVAL_MS` before. `failed`: its send
 * failed, and the next ordinary message starts the new session.
 */
export interface RetryTerminalNullMessage {
  outcome: 'sent' | 'limited' | 'failed';
  /** The time of the outcome. */
  at: number;
}

/** The shortest time between two session reset null messages to one device. */
export const RETRY_TERMINAL_NULL_MESSAGE_INTERVAL_MS = 60 * 60 * 1_000;

const RETRY_TERMINAL_CLASSES: ReadonlySet<string> = new Set<RetryTerminalClass>([
  'missing-sender',
  'missing-prekey',
  'revoked-authority',
  'request-expired',
  'posting-deadline',
  'attempts-exhausted',
  'deletion',
  'abuse-allowance-exhausted',
  'membership-refused',
]);

/**
 * The SDK 13.x name of the class `request-expired`. The dual reader reads a
 * stored `expired-content` terminal as `request-expired`, so a record that the
 * migration did not move yet stays readable. Remove the dual reader only when
 * both conditions are true: the next major SDK version ships, and at least 60
 * days, `RETRY_REQUESTER_RECORD_TTL_MS`, have passed since the publish day of
 * SDK 14.0.0.
 */
const EXPIRED_CONTENT_CLASS = 'expired-content';

/** The class of a stored terminal: the dual reader reads `expired-content` as `request-expired`. */
function readRetryTerminalClass(value: unknown): unknown {
  return value === EXPIRED_CONTENT_CLASS ? 'request-expired' : value;
}

function isRetryTerminal(value: unknown): value is RetryTerminal {
  if (value === null || typeof value !== 'object') return false;
  const terminal = value as Partial<RetryTerminal>;
  const terminalClass = readRetryTerminalClass(terminal.class);
  return (
    typeof terminalClass === 'string' &&
    RETRY_TERMINAL_CLASSES.has(terminalClass) &&
    Number.isFinite(terminal.at) &&
    typeof terminal.emitted === 'boolean'
  );
}

function isRetryTerminalRecovery(value: unknown): value is RetryTerminalRecovery {
  if (value === null || typeof value !== 'object') return false;
  const recovery = value as Partial<RetryTerminalRecovery>;
  const nullMessage = recovery.nullMessage as Partial<RetryTerminalNullMessage> | undefined;
  return (
    typeof recovery.userId === 'string' &&
    Number.isSafeInteger(recovery.deviceId) &&
    (recovery.senderKey === 'applied' || recovery.senderKey === 'skipped') &&
    (nullMessage === undefined ||
      (typeof nullMessage === 'object' &&
        nullMessage !== null &&
        (nullMessage.outcome === 'sent' ||
          nullMessage.outcome === 'limited' ||
          nullMessage.outcome === 'failed') &&
        Number.isFinite(nullMessage.at)))
  );
}

/**
 * Get the stored retry request for one failed envelope. A record older than
 * `RETRY_REQUESTER_RECORD_TTL_MS` does not count.
 *
 * @throws RetryRequestedEnvelopeChangedError When the stored fingerprint is
 *   not the given fingerprint.
 */
export async function getRetryRequest(
  store: ReliabilityMetadataStore,
  failedEnvelopeId: string,
  now = Date.now(),
  fingerprint?: string
): Promise<StoredRetryRequest | null> {
  const record = parseRetryRequest(
    await store.getMetadata(recordKey('retry-requested', failedEnvelopeId)),
    failedEnvelopeId
  );
  if (!record) return null;
  if (record.requestedAt < now - RETRY_REQUESTER_RECORD_TTL_MS) return null;
  if (fingerprint !== undefined && fingerprint !== record.fingerprint) {
    throw new RetryRequestedEnvelopeChangedError();
  }
  return record;
}

/**
 * Parse a stored retry request record of one failed envelope, with the dual
 * reader: a stored `expired-content` terminal reads as `request-expired`.
 *
 * @throws Error When the record is corrupt.
 */
function parseRetryRequest(
  value: string | null,
  failedEnvelopeId: string
): StoredRetryRequest | null {
  const record = parseJson<StoredRetryRequest | null>(value, null);
  if (!record) return null;
  const terminalClass = readRetryTerminalClass(record.terminal?.class);
  if (
    !Number.isFinite(record.requestedAt) ||
    record.failedEnvelopeId !== failedEnvelopeId ||
    !isRetryId(record.retryId) ||
    !Number.isSafeInteger(record.attempt) ||
    record.attempt < 1 ||
    typeof record.answered !== 'boolean' ||
    !Number.isFinite(record.deadlineAt) ||
    (record.postingDeadlineAt !== undefined && !Number.isFinite(record.postingDeadlineAt)) ||
    (record.nextAttemptAt !== undefined && !Number.isFinite(record.nextAttemptAt)) ||
    (record.lastFailureClass !== undefined &&
      record.lastFailureClass !== 'transport-outage' &&
      record.lastFailureClass !== 'rate-refusal') ||
    (record.terminal !== undefined && !isRetryTerminal(record.terminal)) ||
    (record.envelope === undefined && record.terminal === undefined) ||
    (record.receivedAt !== undefined && !Number.isFinite(record.receivedAt)) ||
    (record.errorShown !== undefined && typeof record.errorShown !== 'boolean') ||
    (record.recoveredEmitted !== undefined && typeof record.recoveredEmitted !== 'boolean') ||
    (record.groupId !== undefined && (typeof record.groupId !== 'string' || !record.groupId)) ||
    (record.failedSender !== undefined &&
      (typeof record.failedSender?.userId !== 'string' ||
        !Number.isSafeInteger(record.failedSender.deviceId))) ||
    (record.recovery !== undefined &&
      ((terminalClass !== 'request-expired' && terminalClass !== 'posting-deadline') ||
        !isRetryTerminalRecovery(record.recovery)))
  ) {
    throw new Error('Corrupt retry-request record');
  }
  const parsed = cloneReliabilityValue(record);
  if (parsed.terminal) parsed.terminal.class = terminalClass as RetryTerminalClass;
  return parsed;
}

/**
 * Mark the stored attempt of a retry request answered when a resend or a
 * null message of its retry ID and its attempt number arrives. A member of
 * another attempt number answers nothing. An expired record, a record of
 * another retry ID and an answered attempt stay as they are.
 *
 * @param store - The local store that keeps the request records.
 * @param failedEnvelopeId - The failed envelope of the family.
 * @param retryId - The retry ID of the arriving envelope.
 * @param attempt - The attempt number of the arriving envelope ID.
 * @param now - The current time.
 */
export async function markRetryRequestAnswered(
  store: ReliabilityMetadataStore,
  failedEnvelopeId: string,
  retryId: string,
  attempt: number,
  now = Date.now()
): Promise<void> {
  await serializeMutation(store, async () => {
    const record = await getRetryRequest(store, failedEnvelopeId, now);
    if (
      !record ||
      record.retryId !== retryId ||
      record.answered ||
      record.attempt !== attempt
    ) {
      return;
    }
    // The attempt keeps its time, so its bucket index stays. An answer ends
    // the wait for a later post of the attempt.
    await store.setMetadata(
      recordKey('retry-requested', failedEnvelopeId),
      JSON.stringify({
        ...record,
        answered: true,
        nextAttemptAt: undefined,
        lastFailureClass: undefined,
      })
    );
  });
}

/**
 * Change the lifecycle fields of the stored attempt of a retry request. It
 * writes only when the record holds the given retry ID and attempt, so a
 * change for an attempt that a later attempt replaced writes nothing. A
 * field with the value undefined is removed. The attempt keeps its time,
 * so its bucket index stays.
 *
 * @returns The changed record, or null when no record matched.
 */
export async function updateRetryRequest(
  store: ReliabilityMetadataStore,
  failedEnvelopeId: string,
  retryId: string,
  attempt: number,
  changes: Partial<
    Pick<
      StoredRetryRequest,
      | 'nextAttemptAt'
      | 'lastFailureClass'
      | 'terminal'
      | 'errorShown'
      | 'recoveredEmitted'
      | 'groupId'
      | 'recovery'
    >
  >,
  now = Date.now()
): Promise<StoredRetryRequest | null> {
  return serializeMutation(store, async () => {
    const record = await getRetryRequest(store, failedEnvelopeId, now);
    if (!record || record.retryId !== retryId || record.attempt !== attempt) return null;
    const changed = cloneReliabilityValue({ ...record, ...changes });
    await store.setMetadata(
      recordKey('retry-requested', failedEnvelopeId),
      JSON.stringify(changed)
    );
    return changed;
  });
}

/**
 * The failed envelope IDs of the stored retry requests that are not older
 * than `RETRY_REQUESTER_RECORD_TTL_MS`. The caller reads each record with
 * `getRetryRequest`.
 */
export async function listRetryRequestIds(
  store: ReliabilityMetadataStore,
  now = Date.now()
): Promise<string[]> {
  const firstRetainedDay = dayFor(now - RETRY_REQUESTER_RECORD_TTL_MS);
  const days = parseJson<number[]>(await store.getMetadata(manifestKey('retry-requested')), []);
  const ids: string[] = [];
  for (const day of days) {
    if (day < firstRetainedDay) continue;
    for (const id of parseJson<string[]>(
      await store.getMetadata(bucketKey('retry-requested', day)),
      []
    )) {
      if (!ids.includes(id)) ids.push(id);
    }
  }
  return ids;
}

/** The key prefix of the retry request records before the lifecycle fields. */
const RETRY_REQUESTED_V1_PREFIX = 'reliability:retry-requested:v1';

/** The key prefix of the retry request records of SDK 13.x, with the class `expired-content`. */
const RETRY_REQUESTED_V2_PREFIX = 'reliability:retry-requested:v2';

/** A v1 retry request record, or null for a value that does not parse. */
function parseV1RetryRequest(value: string | null): Omit<StoredRetryRequest, 'deadlineAt'> | null {
  try {
    const record = parseJson<Omit<StoredRetryRequest, 'deadlineAt'> | null>(value, null);
    return record !== null && typeof record === 'object' ? record : null;
  } catch {
    return null;
  }
}

/** A v2 retry request record through the dual reader, or null for a value that does not parse. */
function parseV2RetryRequest(
  value: string | null,
  failedEnvelopeId: string
): StoredRetryRequest | null {
  try {
    return parseRetryRequest(value, failedEnvelopeId);
  } catch {
    return null;
  }
}

/**
 * Move each retry request record of an earlier prefix to the current prefix,
 * and delete the earlier keys.
 *
 * The v1 step: a v1 record has no deadline, so the moved record gets the
 * time of its stored attempt plus `RETRY_REQUEST_DEADLINE_MS`. A v1 record
 * does not tell whether the post of its attempt reached the Relay, so an
 * unanswered record is due at the time of its stored attempt, and the
 * scheduler posts its stored bytes again.
 *
 * The v2 step: the dual reader reads each v2 record, so a stored
 * `expired-content` terminal moves as `request-expired`, with its `at`, its
 * `emitted` and the `recovery` of the record. The step deletes the v2
 * records, then the v2 buckets, and the v2 manifest last, so a stop leaves
 * each record that did not move in the v2 index, and the next start moves it.
 *
 * In each step, a record older than `RETRY_REQUESTER_RECORD_TTL_MS`, and a
 * record that does not parse, is deleted. With no v1 or v2 keys, it writes
 * nothing.
 *
 * The whole migration, the reads of the two manifests included, runs under
 * one lock. When `navigator.locks.request` exists and the store sets
 * `storeIdentity`, the lock is the Web Lock
 * `open-e2ee:retry-request-migration:<store identity>`, so two tabs, workers
 * or threads of one origin that start on one store do not move the same
 * records at the same time. Otherwise the in-process mutation order of the
 * store is the only lock.
 */
export async function migrateRetryRequestRecords(
  store: ReliabilityMetadataStore,
  now = Date.now()
): Promise<void> {
  const scope = originLockScope(store);
  if (scope !== null) {
    return withReliabilityOriginLock(`open-e2ee:retry-request-migration:${scope}`, () =>
      moveRetryRequestRecords(store, now)
    );
  }
  return moveRetryRequestRecords(store, now);
}

/** The body of `migrateRetryRequestRecords`, which its caller runs under the migration lock. */
async function moveRetryRequestRecords(
  store: ReliabilityMetadataStore,
  now: number
): Promise<void> {
  const v1ManifestKey = `${RETRY_REQUESTED_V1_PREFIX}:manifest`;
  const days = parseJson<number[]>(await store.getMetadata(v1ManifestKey), []);
  const v2ManifestKey = `${RETRY_REQUESTED_V2_PREFIX}:manifest`;
  const v2Days = parseJson<number[]>(await store.getMetadata(v2ManifestKey), []);
  if (days.length === 0 && v2Days.length === 0) return;
  await serializeMutation(store, async () => {
    for (const day of days) {
      const v1BucketKey = `${RETRY_REQUESTED_V1_PREFIX}:bucket:${day}`;
      for (const id of parseJson<string[]>(await store.getMetadata(v1BucketKey), [])) {
        const v1RecordKey = `${RETRY_REQUESTED_V1_PREFIX}:record:${encodeURIComponent(id)}`;
        const record = parseV1RetryRequest(await store.getMetadata(v1RecordKey));
        if (
          record &&
          Number.isFinite(record.requestedAt) &&
          record.requestedAt >= now - RETRY_REQUESTER_RECORD_TTL_MS
        ) {
          const retainedDays = await pruneExpiredBuckets(store, 'retry-requested', now);
          await store.setMetadata(
            recordKey('retry-requested', id),
            JSON.stringify({
              ...record,
              deadlineAt: record.requestedAt + RETRY_REQUEST_DEADLINE_MS,
              ...(!record.answered &&
                record.envelope !== undefined && { nextAttemptAt: record.requestedAt }),
            })
          );
          await indexRecord(store, 'retry-requested', id, record.requestedAt, retainedDays);
        }
        await store.deleteMetadata(v1RecordKey);
      }
      await store.deleteMetadata(v1BucketKey);
    }
    if (days.length > 0) await store.deleteMetadata(v1ManifestKey);
    for (const day of v2Days) {
      const v2BucketKey = `${RETRY_REQUESTED_V2_PREFIX}:bucket:${day}`;
      for (const id of parseJson<string[]>(await store.getMetadata(v2BucketKey), [])) {
        const v2RecordKey = `${RETRY_REQUESTED_V2_PREFIX}:record:${encodeURIComponent(id)}`;
        const record = parseV2RetryRequest(await store.getMetadata(v2RecordKey), id);
        if (record && record.requestedAt >= now - RETRY_REQUESTER_RECORD_TTL_MS) {
          const retainedDays = await pruneExpiredBuckets(store, 'retry-requested', now);
          await store.setMetadata(recordKey('retry-requested', id), JSON.stringify(record));
          await indexRecord(store, 'retry-requested', id, record.requestedAt, retainedDays);
        }
        await store.deleteMetadata(v2RecordKey);
      }
      await store.deleteMetadata(v2BucketKey);
    }
    if (v2Days.length > 0) await store.deleteMetadata(v2ManifestKey);
  });
}

/**
 * Record the request envelope of a retry request before its post, and the
 * family index entry from its retry ID to the failed envelope ID. One
 * mutation writes both. The two writes are serialized, not atomic, and the
 * index write comes first. Only a failure between the two writes leaves an
 * index entry with no request record, so the case is practically
 * unreachable. A member of that retry ID then still resolves to the
 * failed envelope. Its decrypt stores the failed envelope processed, and
 * its decrypt failure creates attempt 1 under a new retry ID. A record
 * that a member creates has no fingerprint, so a later failure of the
 * failed envelope with a fingerprint reads as a changed envelope and posts
 * nothing. A later attempt replaces the earlier one in one write, so the
 * record holds an attempt at each point.
 */
export async function storeRetryRequest(
  store: ReliabilityMetadataStore,
  request: StoredRetryRequest
): Promise<void> {
  await serializeMutation(store, async () => {
    // A request with no envelope posted nothing, so no member can name it.
    if (request.envelope) await indexRetryFamily(store, request);
    const key = recordKey('retry-requested', request.failedEnvelopeId);
    const replaced = parseJson<StoredRetryRequest | null>(await store.getMetadata(key), null);
    const retainedDays = await pruneExpiredBuckets(store, 'retry-requested', request.requestedAt);
    await store.setMetadata(key, JSON.stringify(request));
    await indexRecord(
      store,
      'retry-requested',
      request.failedEnvelopeId,
      request.requestedAt,
      retainedDays
    );
    // The bucket of the replaced attempt would prune the new attempt early.
    if (replaced && dayFor(replaced.requestedAt) !== dayFor(request.requestedAt)) {
      await unindexRecord(store, 'retry-requested', request.failedEnvelopeId, replaced.requestedAt);
    }
  });
}

/**
 * Write the family index entry of a request attempt. Each attempt writes it
 * again with its own time, so the entry lives as long as the request record.
 */
async function indexRetryFamily(
  store: ReliabilityMetadataStore,
  request: StoredRetryRequest
): Promise<void> {
  const key = recordKey('retry-family', request.retryId);
  const replaced = parseJson<{ indexedAt: number } | null>(await store.getMetadata(key), null);
  const retainedDays = await pruneExpiredBuckets(store, 'retry-family', request.requestedAt);
  await store.setMetadata(
    key,
    JSON.stringify({ failedEnvelopeId: request.failedEnvelopeId, indexedAt: request.requestedAt })
  );
  await indexRecord(store, 'retry-family', request.retryId, request.requestedAt, retainedDays);
  if (replaced && dayFor(replaced.indexedAt) !== dayFor(request.requestedAt)) {
    await unindexRecord(store, 'retry-family', request.retryId, replaced.indexedAt);
  }
}

/**
 * The retry request that a resend or a null message answers. The sender
 * takes it from the request envelope and its payload.
 */
export interface RetryResendTarget {
  /** The retry ID of the requester's record. The answer IDs derive from it. */
  retryId: string;
  /** The ID of the request attempt that the answer goes to. */
  requestEnvelopeId: string;
  /** The ID of the envelope that the requester could not decrypt. */
  failedEnvelopeId: string;
  /** A resend of the content, or the null message of a session reset. */
  kind: 'resend' | 'null';
}

/**
 * The stored answer to the retry requests for one failed envelope. The
 * record key is the device that gets the answer and the failed envelope
 * ID. The record holds the last encryption: a later post for the same
 * request attempt and kind sends these bytes with this operation epoch
 * again, so the Relay sees one operation. The record also holds the
 * acceptance-unknown mark of that attempt, after which nothing more posts
 * under its ID.
 */
export interface StoredRetryResend extends RetryResendTarget {
  /**
   * The attempt number of the request that the answer goes to, from
   * `retryRequestAttempt`. With the retry ID and the kind, it names the
   * client message ID of the post.
   */
  attempt: number;
  /** The operation epoch of the stored bytes. The record expires from this time. */
  operationEpochMilliseconds: number;
  transportMode: StoredOutgoingMessageIntent['transportMode'];
  /**
   * The sealed authorization of the post. A group endorsement is stored by
   * its group, and the endorsement of the device's account resolves again
   * at each post.
   */
  sealedSenderAuth?:
    | { type: 'accessKey'; unidentifiedAccessKey: string }
    | { type: 'groupSendToken'; groupId: string };
  contentHint?: ContentHint;
  message: StoredOutgoingDeviceMessage;
  /**
   * Set when the Relay refused the stored bytes with OPERATION_EXPIRED. The
   * Relay acceptance of the attempt is unknown, so nothing more posts under
   * its ID, and no new encryption replaces it. A record without the field
   * is not marked.
   */
  acceptanceUnknown?: true;
  /** A stored encryption has no terminal state. */
  terminal?: undefined;
}

/**
 * The conclusive end of the answer to one device for one failed envelope,
 * in place of an encryption. The sender answers no later request for that
 * envelope from that device. The record expires from the time of the end.
 */
export interface RetryResendTerminal extends RetryResendTarget {
  /** The attempt number of the request that ended the answer. */
  attempt: number;
  /** The user that asked for the answer. */
  recipientUserId: string;
  /** The device that asked for the answer. */
  recipientDeviceId: number;
  terminal: RetryTerminal;
}

/**
 * A direct send gives each device of the recipient the same message ID, so
 * one failed envelope ID can come from more than one device.
 */
function retryResendRecordId(
  recipientUserId: string,
  recipientDeviceId: number,
  failedEnvelopeId: string
): string {
  return JSON.stringify([recipientUserId, recipientDeviceId, failedEnvelopeId]);
}

/**
 * Get the stored answer to one device for one failed envelope. A record
 * older than `RELIABILITY_RECORD_TTL_MS` does not count.
 */
export async function getRetryResend(
  store: ReliabilityMetadataStore,
  recipientUserId: string,
  recipientDeviceId: number,
  failedEnvelopeId: string,
  now = Date.now()
): Promise<StoredRetryResend | RetryResendTerminal | null> {
  const record = parseJson<StoredRetryResend | RetryResendTerminal | null>(
    await store.getMetadata(
      recordKey(
        'retry-resend',
        retryResendRecordId(recipientUserId, recipientDeviceId, failedEnvelopeId)
      )
    ),
    null
  );
  if (!record) return null;
  if (record.terminal !== undefined) {
    if (
      !isRetryTerminal(record.terminal) ||
      record.failedEnvelopeId !== failedEnvelopeId ||
      !isRetryId(record.retryId) ||
      typeof record.requestEnvelopeId !== 'string' ||
      (record.kind !== 'resend' && record.kind !== 'null') ||
      record.recipientUserId !== recipientUserId ||
      record.recipientDeviceId !== recipientDeviceId ||
      !answersItsRequestAttempt(record)
    ) {
      throw new Error('Corrupt retry-resend record');
    }
    if (record.terminal.at < now - RELIABILITY_RECORD_TTL_MS) return null;
    return cloneReliabilityValue(record);
  }
  if (
    !Number.isFinite(record.operationEpochMilliseconds) ||
    record.failedEnvelopeId !== failedEnvelopeId ||
    !isRetryId(record.retryId) ||
    typeof record.requestEnvelopeId !== 'string' ||
    (record.kind !== 'resend' && record.kind !== 'null') ||
    record.message?.recipientUserId !== recipientUserId ||
    record.message.recipientDeviceId !== recipientDeviceId ||
    !answersItsRequestAttempt(record)
  ) {
    throw new Error('Corrupt retry-resend record');
  }
  if (record.operationEpochMilliseconds < now - RELIABILITY_RECORD_TTL_MS) return null;
  return cloneReliabilityValue(record);
}

/** True when the record carries the attempt number of its request. */
function answersItsRequestAttempt(record: StoredRetryResend | RetryResendTerminal): boolean {
  const member = retryFamilyMember(record.requestEnvelopeId);
  return (
    member?.kind === 'retry-request' &&
    member.retryId === record.retryId &&
    member.attempt === record.attempt
  );
}

/** The time from which a retry-resend record expires. */
function retryResendTime(record: StoredRetryResend | RetryResendTerminal): number {
  return record.terminal === undefined ? record.operationEpochMilliseconds : record.terminal.at;
}

/**
 * Record the encrypted bytes of a retry resend before their post, or the
 * terminal state of the answer. A later write replaces the earlier one in
 * one write, so the record holds one state at each point. Throws, and
 * writes nothing, when the attempt is not the attempt number of the
 * request envelope.
 */
export async function storeRetryResend(
  store: ReliabilityMetadataStore,
  resend: StoredRetryResend | RetryResendTerminal
): Promise<void> {
  if (resend.attempt !== retryRequestAttempt(resend)) {
    throw new Error('A retry resend carries the attempt number of its request');
  }
  await serializeMutation(store, async () => {
    const id =
      resend.terminal === undefined
        ? retryResendRecordId(
            resend.message.recipientUserId,
            resend.message.recipientDeviceId,
            resend.failedEnvelopeId
          )
        : retryResendRecordId(
            resend.recipientUserId,
            resend.recipientDeviceId,
            resend.failedEnvelopeId
          );
    const key = recordKey('retry-resend', id);
    const replaced = parseJson<StoredRetryResend | RetryResendTerminal | null>(
      await store.getMetadata(key),
      null
    );
    const time = retryResendTime(resend);
    const retainedDays = await pruneExpiredBuckets(store, 'retry-resend', time);
    await store.setMetadata(key, JSON.stringify(resend));
    await indexRecord(store, 'retry-resend', id, time, retainedDays);
    // The bucket of the replaced time would prune the new record early.
    if (replaced && dayFor(retryResendTime(replaced)) !== dayFor(time)) {
      await unindexRecord(store, 'retry-resend', id, retryResendTime(replaced));
    }
  });
}
