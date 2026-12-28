/**
 * Receive-work queue record and query types.
 */

import type { ReceivedMessageKey } from '../local/store/reliability';

/**
 * The stage of one receive record.
 *
 * - `decrypted`: the ratchet step and the plaintext are committed, and the
 *   application has not got the content yet.
 * - `receipt-due`: the application got the content, and a delivery receipt
 *   is owed. The record holds no plaintext.
 * - `awaiting-completion`: the helper returned the content, and the
 *   application has not called `completeReceive` yet.
 */
export type ReceiveWorkStage = 'decrypted' | 'receipt-due' | 'awaiting-completion';


/**
 * Shared fields of one received message that the device decrypted and has not
 * finished. The record is protocol state: the store keeps it with the same
 * protection as its sessions.
 */
export interface ReceiveWorkRecordBase {
  /** The delivered fingerprint of the envelope. */
  workId: string;
  /** Increases by one on each write. A write names the revision that it replaces. */
  revision: number;
  /**
   * `signal-relay` or `relay` for a Relay delivery, `caller` for an envelope
   * that the application passed. `signal-relay` is the same origin as
   * `relay`. This release writes `signal-relay`. SDK 14.3.0 and earlier
   * wrote `relay`. This release reads both values, so a store must keep the
   * value that it was given.
   */
  origin: 'relay' | 'signal-relay' | 'caller';
  /** The local arrival order. */
  arrivalSeq: number;
  /**
   * The time of the first durable local admission. No later write changes
   * it. It is the expiry base and the fallback receipt timestamp.
   */
  receivedAt: number;
  /** The record is not processed before this time. */
  dueAt: number;
  /** The UTF-8 size of the record. */
  sizeBytes: number;
  /** The message ID that the application sees. */
  messageId: string;
  envelopeId?: string;
  senderUserId: string;
  senderDeviceId: number;
  messageType?: 'prekey_bundle' | 'ciphertext' | 'sender_key';
  serverTimestamp?: number;
  arrivedSealed?: boolean;
  /**
   * The timestamp of the sender.
   *
   * - `decrypted`: the timestamp of the Relay envelope. The restore of the
   *   record checks that the content carries the same timestamp. A caller
   *   envelope has none.
   * - `receipt-due`: the timestamp of the content, which the delivery
   *   receipt names. Without it, the receipt names `receivedAt`.
   */
  senderTimestamp?: number;
  /**
   * The raw group of the content. A sender-key record sets it at commit.
   * A record that waits for its group sets it when it blocks, or when it
   * waits behind an earlier record of its group.
   */
  groupId?: string;
  /** The acknowledgment of the envelope, written in the commit. */
  ackIntent?: { at: number; hasReceiptJoin: boolean };
  /**
   * The join decision of the Relay: true when the Relay sends the receipt.
   * SDK 14.3.0 and earlier wrote the decision under this name. This release
   * reads it, and writes it only to keep it in step on a record that holds
   * it.
   */
  relayOwnsReceipt?: boolean;
  /**
   * The join decision of the Relay under its Signal Protocol Relay name.
   * This release writes it. It reads both names, and the new name wins. A
   * record that holds both names with different values is invalid: a store
   * refuses it with `SignalProtocolRelayNameConflictError`.
   */
  signalProtocolRelayOwnsReceipt?: boolean;
  /**
   * The number of `onMessageDecrypted` attempts that started for the
   * content. The count is written before each attempt, so an attempt that
   * ends the process counts. After 10, the record no longer holds back the
   * later records of its conversation. Absent before the first attempt.
   */
  hookAttempts?: number;
  /** The failed envelope that this record resends. */
  failedEnvelopeId?: string;
}

/** A receive record whose ratchet step and plaintext are committed, awaiting application delivery. */
export interface DecryptedReceiveWorkRecord extends ReceiveWorkRecordBase {
  stage: 'decrypted';
  /** The decrypted content. */
  plaintext?: string;
  /** The record waits for an update of the state of `groupId`. */
  blockedOn?: 'group-update';
  received?: never;
}

/** A receive record returned by the receive helper, awaiting `completeReceive`. */
export interface AwaitingCompletionReceiveWorkRecord extends ReceiveWorkRecordBase {
  stage: 'awaiting-completion';
  /** The decrypted content. */
  plaintext?: string;
  blockedOn?: never;
  received?: never;
}

/** A receive record whose content was delivered and that still owes a delivery receipt. */
export interface ReceiptDueReceiveWorkRecord extends ReceiveWorkRecordBase {
  stage: 'receipt-due';
  /** Absent in `receipt-due`. */
  plaintext?: never;
  blockedOn?: never;
  /**
   * `receipt-due`: the key of the content that the application got. The
   * completion of the record records the key again, so a later copy with
   * the key is dropped. The key holds `senderUserId` and `timestamp` only. A
   * record that SDK 13.x wrote can hold a key that also has `senderDeviceId`
   * and `contentDigest`. A store accepts both shapes until the next major SDK
   * version after this one.
   */
  received?: ReceivedMessageKey;
}

/**
 * One received message that the device decrypted and has not finished.
 * Discriminated on `stage`. The record is protocol state: the store keeps it
 * with the same protection as its sessions.
 */
export type ReceiveWorkRecord =
  | DecryptedReceiveWorkRecord
  | AwaitingCompletionReceiveWorkRecord
  | ReceiptDueReceiveWorkRecord;

/**
 * Builds the receive record of decrypted content. The decrypt calls it in
 * its commit, with the plaintext and, for a sender-key message, the raw
 * group.
 */
export type ReceiveWorkSeed = (content: {
  plaintext: string;
  groupId?: string;
}) => ReceiveWorkRecord;

/** A query of the receive records, in arrival order. */
export interface ReceiveWorkQuery {
  stage?: ReceiveWorkStage;
  /** Only records with `dueAt` at or before this time. */
  dueBy?: number;
  /**
   * Only records after this position in arrival order: an `arrivalSeq`
   * above it, or an equal `arrivalSeq` with a `workId` above it. Pass the
   * last record of the page before.
   */
  after?: Pick<ReceiveWorkRecord, 'arrivalSeq' | 'workId'>;
  /** The most records to return. */
  limit?: number;
}

/** A query of the metadata keys that start with one prefix. */
export interface MetadataKeyQuery {
  /** Only keys that start with this prefix. */
  prefix: string;
  /** Only keys above this key, in UTF-16 code unit order. Pass the last key of the page before. */
  after?: string;
  /** The most keys to return. */
  limit?: number;
}

/** The number and the total size of receive records. */
export interface ReceiveWorkUsage {
  items: number;
  bytes: number;
}

/** One metadata write in the atomic completion of a receive record. Null deletes. */
export interface ReceiveWorkMetadataWrite {
  key: string;
  value: string | null;
}
