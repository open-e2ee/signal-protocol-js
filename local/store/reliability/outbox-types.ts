/**
 * Outgoing message intent types, locks, end-report tracking, and pure read/helper
 * functions shared across outbox, timestamp reservation, and delivery ledgers.
 */

import type { ContentHint } from '../../../types/messages';
import { createKeyedLocks, withKeyedLock } from '../../../internal/concurrency/keyed-lock';
import { originLockScope } from '../../../internal/concurrency/origin-lock';
import { withReliabilityOriginLock } from '../reliability-locks';
import {
  cloneReliabilityValue,
  OUTGOING_POSTING_WINDOW_MS,
  parseJson,
  recordKey,
  RELIABILITY_RECORD_TTL_MS,
  type ReliabilityMetadataStore,
} from './ledger';

export interface StoredOutgoingDeviceMessage {
  recipientUserId: string;
  recipientDeviceId: number;
  timestamp: number;
  clientMessageId?: string;
  ciphertext: string;
  messageType: 'prekey_bundle' | 'ciphertext' | 'sender_key';
  recipientRegistrationId?: number;
  sealedSenderMessage?: string;
  sealedSenderAccessKey?: string;
  sealedSenderAuthorization?: 'access_key' | 'group_send_token';
  sealedSenderDeliveryMode?: 'preferred' | 'required';
  /**
   * The signed expiration, in milliseconds, of the sender certificate in
   * `sealedSenderMessage`. A replay seals `ciphertext` again with a new
   * certificate when this time is near or past, or when the record has no
   * value. An earlier SDK writes no value and ignores the field.
   */
  sealedSenderCertificateExpiresAt?: number;
  /**
   * The own sender key that a distribution pre-message gives. When the Relay
   * accepts the pre-message, the send records a handoff row for this key and
   * `recipientRegistrationId`. It holds no key material.
   */
  senderKeyHandoff?: { senderKeyId: string; generation: number };
}

export interface StoredGroupSharedMessage {
  groupId: string;
  sentMessageBase64: string;
  recipientUserIds: string[];
  deliveryMode: 'preferred' | 'required';
  /**
   * The signed expiration, in milliseconds, of the sender certificate in
   * `sentMessageBase64`. A replay seals the group ciphertext again with a
   * new certificate when this time is near or past, or when the record has
   * no value. An earlier SDK writes no value and ignores the field.
   */
  sealedSenderCertificateExpiresAt?: number;
}

export interface StoredOutgoingMessageIntent {
  kind: 'direct' | 'group';
  clientMessageId: string;
  recipientId: string;
  plaintextDigest: string;
  clientTimestamp: number;
  createdAt: number;
  transportMode: 'identified' | 'sealed_sender_preferred' | 'sealed_sender_required';
  sealedSenderAuth?: { type: 'accessKey'; unidentifiedAccessKey: string };
  contentHint?: ContentHint;
  /**
   * The attachment of a binary send. `message` is the exact serialized
   * attachment message that the intent encrypts, and `fileDigest` is the
   * base64 SHA-256 digest of the source file. A repeat of the send with the
   * same file sends `message` again and uploads nothing. The record keeps it
   * for its life, also after completion.
   */
  binaryAttachment?: { fileDigest: string; message: string };
  preMessages?: StoredOutgoingDeviceMessage[];
  deviceMessages: StoredOutgoingDeviceMessage[];
  syncMessages: StoredOutgoingDeviceMessage[];
  groupMemberUserIds?: string[];
  groupRecipientDeviceCount?: number;
  groupCiphertext?: string;
  groupSenderKeyDistributionId?: string;
  groupSharedMessage?: StoredGroupSharedMessage;
  /**
   * A direct send posted before it read the recipient's device list, and has
   * not yet applied the list to this intent.
   */
  reconcilePending?: true;
  /**
   * The restarts of each phase of a declared send. The write that commits a
   * repair also adds one to the count of its phase.
   */
  deviceSetRestarts?: { recipient?: number; sync?: number };
  /** The terminal record of a phase that ended without reconciliation. */
  deviceSetUnresolved?: StoredDeviceSetUnresolved;
  /**
   * The listed devices of each phase of a declared send that had no prekey
   * bundle at the last repair of the phase. They have no message in the
   * intent. A replay starts a session with each of them before its first
   * post, so a device that uploaded a bundle after the repair gets the
   * message. A terminal end keeps them, and no later replay posts to them.
   */
  deviceSetBundleMissing?: {
    recipient?: OutgoingGroupDevice[];
    sync?: OutgoingGroupDevice[];
  };
  /**
   * On a declared intent, the recipient phase completed and the sync phase
   * did not. The intent keeps its sync messages, and a replay before
   * `deadlineAt` posts only them. At or after `deadlineAt`, a replay posts
   * nothing and returns the stored result with `syncPending`. With no sync
   * messages, the read of the own device list failed, and a replay reads it
   * again. When that read finds no other own device, the replay completes the
   * sync phase with no post and returns the result without `syncPending`.
   *
   * On an undeclared intent, the posting deadline stopped the sync posts. A
   * replay returns the stored result with `syncPending` and posts nothing.
   */
  syncPending?: true;
  /**
   * The posting deadline: the earlier of `createdAt` and `clientTimestamp`,
   * plus `OUTGOING_POSTING_WINDOW_MS`. The first write stores it. An intent
   * that an earlier SDK stored gets it at its next mutation write, from the
   * same terms. No request of the intent starts at or after it.
   */
  deadlineAt?: number;
  /**
   * The end of an open intent at its posting deadline. Its absence means
   * that the intent is open. `result` takes precedence over it.
   */
  outcome?: 'failed' | 'acceptance-unknown';
  /**
   * The SDK send driver ended or completed this intent and has not yet
   * reported the end through `onSendOutcome`. The end write or the completion
   * write sets it. The driver clears it before it calls the hook, so a crash
   * before the clear reports the end at the next start. An application send
   * never sets it: its end is reported in memory.
   */
  outcomeReportPending?: true;
  /** The time at which the driver cleared `outcomeReportPending`. */
  outcomeReportedAt?: number;
  /**
   * The SDK made this send for itself, as a sender key distribution. Its
   * end never reaches `onSendOutcome`, from an application call or from the
   * driver, so no end write sets `outcomeReportPending` on it.
   */
  internal?: true;
  /**
   * The progress of each destination device, keyed by
   * `outgoingDestinationProgressKey`. A send writes the entry of a device
   * before each request and after each answer, and the end write merges the
   * class of each recipient device. The completion keeps it.
   */
  destinationProgress?: Record<string, StoredDestinationProgress>;
  /**
   * The intent wrote the progress of each destination before each of its
   * requests, from its first write. Without it, an earlier SDK can have
   * posted a destination with no progress written, so a new entry starts
   * uncertain.
   */
  progressFromStart?: true;
  /**
   * The manual resends of an ended intent, in the order of their start. An
   * intent with no resend has no field, and `outgoingManualResends` reads it
   * as an empty list.
   */
  manualResends?: StoredManualResend[];
  result?: {
    clientMessageId: string;
    messageId: string;
    timestamp: number;
    recipientDeviceCount: number;
    duplicate?: boolean;
    expiresAt?: number;
    refusedDestinationCount?: number;
    groupId?: string;
  };
}

/**
 * One manual resend of an ended intent. It is a new operation: its posts
 * carry `manualMessageId` and its own operation epoch, and its posting
 * deadline is its own. The content of each message keeps the client
 * timestamp of the intent. The intent keeps its own epoch, `deadlineAt` and
 * `outcome`.
 */
export interface StoredManualResend {
  /** The client message ID of each post of the resend: `<clientMessageId>:manual:N`, N from 1. */
  manualMessageId: string;
  /** The time of the first write of the resend. One clock read gives it and the epoch. */
  createdAt: number;
  /** The operation epoch of each post of the resend. */
  operationEpochMilliseconds: number;
  /** The posting deadline of the resend: `createdAt` plus `OUTGOING_POSTING_WINDOW_MS`. */
  deadlineAt: number;
  /** The encrypted message of each destination device, which each post of the resend sends again. */
  messages: StoredManualResendMessage[];
  /** The progress of each destination of the resend, keyed by `outgoingDestinationProgressKey`. */
  destinationProgress?: Record<string, StoredDestinationProgress>;
  /** The Relay result, when the Relay accepted each destination of the resend. */
  result?: StoredOutgoingMessageIntent['result'];
  /** The end of the resend at its posting deadline. `result` takes precedence over it. */
  outcome?: NonNullable<StoredOutgoingMessageIntent['outcome']>;
  /** The time of the end write of the resend, which also gives its report. */
  outcomeReportedAt?: number;
}

/** The encrypted message of one destination device of a manual resend. */
export interface StoredManualResendMessage {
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
}

/** The progress of one destination device of an outgoing intent. */
export interface StoredDestinationProgress {
  phase: 'recipient' | 'sync';
  userId: string;
  deviceId: number;
  /** The client message ID that the posts to this device carry. */
  postMessageId: string;
  state: 'pending' | 'posted' | 'accepted' | 'refused' | 'unknown';
  /** The number of requests that started for this device. */
  requests: number;
  /**
   * A request for this device can have reached the Relay with no answer
   * that proves its outcome. Once set, it stays set.
   */
  uncertain?: true;
  /**
   * A repair replaced the message of this device after a stale
   * registration: a stale-device repair, or a device-set repair that
   * removed this device. The Relay can hold the replaced message under the
   * message ID, sealed to the old session, so a `RETRY_CONFLICT` answer to
   * the repost does not prove acceptance. A repair that only adds a missing
   * device sets `repairedFor` and not this mark: the Relay stores nothing
   * under the message ID for a device-set refusal, so a `RETRY_CONFLICT`
   * answer for an added device names a copy that another writer posted
   * while the device was registered. No released SDK version wrote
   * `repaired` or `repairedFor` (13.3.0 is the last release), so no
   * migration reads an earlier meaning.
   */
  repaired?: true;
  /**
   * The recovery that the last repair of this device ran, and the client
   * message ID of the message that it stored. Each repair sets it, with or
   * without `repaired`. An entry that has `repaired` without this field
   * counts each refusal as a refusal of its repair.
   */
  repairedFor?: {
    recovery: 'stale-device' | 'device-set';
    postMessageId: string;
  };
  /**
   * The Relay code of the last answer when that answer is a refusal, or the
   * kind of a refusal with no Relay code: `device-set`, `sealed-sender-auth`
   * or `device-rejection`. A later request or a later answer of another
   * class clears it.
   */
  refusalCode?: string;
  /** The recovery for the refusal ran, and the Relay refused the repost too. */
  repairSpent?: true;
  generation?: number;
  messageId?: string;
  enqueuedAt?: number;
  expiresAt?: number;
  duplicate?: true;
}

/** The terminal record of a declared send phase that ended without reconciliation. */
export interface StoredDeviceSetUnresolved {
  phase: 'recipient' | 'sync';
  reason: 'exhausted' | 'expired';
  restarts: number;
  lastRefusal?: {
    code: 'DEVICE_SET_MISMATCH' | 'STALE_DEVICE' | 'BUNDLE_NOT_FOUND';
    accounts: {
      userId: string;
      missingDeviceIds: number[];
      extraDeviceIds: number[];
      staleDeviceIds: number[];
    }[];
  };
}

const outgoingIntentLocks = createKeyedLocks();
const outgoingIntentEndReports = new WeakMap<object, Map<string, OutgoingIntentEndReport>>();

/**
 * The end of one send call, as the end write or the completion write of its
 * intent records it. The send call that holds the intent lock gives it.
 */
export interface OutgoingIntentEndReport {
  /** The SDK send driver made the call. Its end write then sets `outcomeReportPending`. */
  readonly driven: boolean;
  /**
   * The SDK made the send for itself. A new intent of the call stores
   * `internal`, and its end is never reported.
   */
  readonly internal?: true;
  /**
   * The intent as the call ended or completed it. Only a write that ends an
   * open intent sets it: a replay of an ended or completed intent does not.
   */
  ended?: StoredOutgoingMessageIntent;
}

/** The end report of the send call that holds the lock of this intent. */
export function outgoingIntentEndReport(
  store: ReliabilityMetadataStore,
  clientMessageId: string
): OutgoingIntentEndReport | undefined {
  return outgoingIntentEndReports.get(store as object)?.get(clientMessageId);
}

/**
 * Run `operation` under the lock of one outgoing intent. When
 * `navigator.locks.request` exists and the store sets `storeIdentity`, the
 * lock is the Web Lock `open-e2ee:outbox:<store identity>:<clientMessageId>`,
 * so the tabs, workers and threads of one origin that share the store share
 * it. Otherwise it is an in-process lock keyed by the store object. The lock
 * is not reentrant. With `report`, an end write or a completion write of the
 * intent during `operation` records the end in it.
 */
export async function withOutgoingMessageIntentLock<T>(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  operation: () => Promise<T>,
  report?: OutgoingIntentEndReport
): Promise<T> {
  const reported = report
    ? async () => {
        let reports = outgoingIntentEndReports.get(store as object);
        if (!reports) {
          reports = new Map();
          outgoingIntentEndReports.set(store as object, reports);
        }
        reports.set(clientMessageId, report);
        try {
          return await operation();
        } finally {
          reports.delete(clientMessageId);
        }
      }
    : operation;
  const scope = originLockScope(store);
  if (scope !== null) {
    return withReliabilityOriginLock(`open-e2ee:outbox:${scope}:${clientMessageId}`, reported);
  }
  return withKeyedLock(outgoingIntentLocks, store, clientMessageId, reported);
}

/** One device of a group intent: an account and one of its devices. */
export interface OutgoingGroupDevice {
  userId: string;
  deviceId: number;
}

/**
 * The result of a completed intent as a send returns it. A pending sync
 * phase gives `syncPending`.
 */
export function outgoingMessageIntentResult(
  intent: StoredOutgoingMessageIntent
):
  | (NonNullable<StoredOutgoingMessageIntent['result']> & {
      clientTimestamp: number;
      syncPending?: true;
    })
  | undefined {
  if (!intent.result) return undefined;
  return {
    ...cloneReliabilityValue(intent.result),
    clientTimestamp: intent.clientTimestamp,
    ...(intent.syncPending && { syncPending: true as const }),
  };
}

export function outgoingDeviceKey({ userId, deviceId }: OutgoingGroupDevice): string {
  return `${userId}\u0000${String(deviceId)}`;
}

/**
 * The posting deadline of an intent: the stored `deadlineAt`, else the
 * earlier of `createdAt` and `clientTimestamp`, plus
 * `OUTGOING_POSTING_WINDOW_MS`. An intent that an earlier SDK stored has no
 * `deadlineAt`, and it gets the same value from its stored times.
 */
export function outgoingMessageDeadlineAt(
  intent: Pick<StoredOutgoingMessageIntent, 'createdAt' | 'clientTimestamp' | 'deadlineAt'>
): number {
  return (
    intent.deadlineAt ??
    Math.min(intent.createdAt, intent.clientTimestamp) + OUTGOING_POSTING_WINDOW_MS
  );
}

/** Store the posting deadline on an open intent that has none. */
export function stampOutgoingDeadline(existing: StoredOutgoingMessageIntent): void {
  if (existing.result || existing.deadlineAt !== undefined) return;
  existing.deadlineAt = outgoingMessageDeadlineAt(existing);
}

/** The `destinationProgress` key of one device of one post. */
export function outgoingDestinationProgressKey(
  postMessageId: string,
  device: OutgoingGroupDevice
): string {
  return `${postMessageId}\u0000${outgoingDeviceKey(device)}`;
}

/**
 * The manual resends of an intent. An intent that an earlier SDK stored, or
 * that has no resend, has no `manualResends` field and reads as an empty
 * list.
 */
export function outgoingManualResends(
  intent: Pick<StoredOutgoingMessageIntent, 'manualResends'>
): StoredManualResend[] {
  return intent.manualResends ?? [];
}

/**
 * The time that the retention of an intent counts from: its `createdAt`, or
 * the `createdAt` of its latest manual resend. The ledger indexes the intent
 * at this time, so a manual resend keeps the intent, and its listing, for
 * `RELIABILITY_RECORD_TTL_MS` after the resend. That is past the posting
 * deadline of the resend.
 */
export function outgoingIntentRetainedFrom(
  intent: Pick<StoredOutgoingMessageIntent, 'createdAt' | 'manualResends'>
): number {
  return Math.max(
    intent.createdAt,
    ...outgoingManualResends(intent).map((resend) => resend.createdAt)
  );
}

/** True when a manual resend has neither a result nor an outcome. */
export function isOpenManualResend(resend: StoredManualResend): boolean {
  return resend.result === undefined && resend.outcome === undefined;
}

/**
 * The client message ID of manual resend number `n` of an intent, from 1.
 */
export function manualResendMessageId(clientMessageId: string, n: number): string {
  return `${clientMessageId}:manual:${String(n)}`;
}

export async function getOutgoingMessageIntent(
  store: ReliabilityMetadataStore,
  clientMessageId: string,
  now = Date.now()
): Promise<StoredOutgoingMessageIntent | null> {
  const record = parseJson<StoredOutgoingMessageIntent | null>(
    await store.getMetadata(recordKey('outbox', clientMessageId)),
    null
  );
  if (!record || outgoingIntentRetainedFrom(record) < now - RELIABILITY_RECORD_TTL_MS) return null;
  return cloneReliabilityValue(record);
}
