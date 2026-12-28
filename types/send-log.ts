/**
 * Message record and group send-log persistence contracts.
 */

import type { ContentHint } from './messages';

// ============================================================================
// MESSAGE RECORD TYPES (SESAME Spec Section 6.2)
// ============================================================================

/**
 * MessageRecord for SESAME retry request resending
 *
 * Per SESAME Specification Section 4.1:
 *
 * > "Each MessageRecord stores the following values:
 * >  - The plaintext of the encrypted message
 * >  - The UserID for the recipient device
 * >  - The SessionID for the session the message was encrypted with"
 *
 * The SessionID detects orphaned sessions during resending:
 *
 * > "If the DeviceRecord's active session matches the SessionID from the
 * > relevant MessageRecord, then the sending device creates a new initiating
 * > session... This prevents the sending device from repeatedly sending a
 * > message using an orphaned session which does not match any recipient
 * > session."
 *
 * The client timestamp assigned before encryption indexes a message.
 *
 * The client keeps a record only when `protocol.contentRecovery` keeps
 * content, and only for the content retention: 14 days from `createdAt` by
 * default, at most 30. The record holds no retry count. The client answers
 * at most `MAX_RETRY_RESPONSES_PER_MESSAGE` retry requests for one message.
 */
export interface MessageRecord {
  /** Device address (userId:deviceId format) for the recipient device */
  sessionId: string;

  /**
   * Client timestamp for message identification.
   * Set by sender BEFORE encryption. Used for retry request matching.
   * This is the PRIMARY key for message lookup.
   */
  timestamp: number;

  /** Recipient's user ID */
  recipientUserId: string;

  /** Recipient's device ID */
  recipientDeviceId: number;

  /** Original plaintext message (stored for resending) */
  plaintext: string;

  /**
   * The store clock when the store first wrote the record. Retention reads
   * this value, so the message timestamp never changes retention.
   */
  createdAt: number;

  /**
   * Sender's ratchet key (DHs.publicKey) at send time, for retry session matching.
   *
   * If the sender's current DHs differs from this stored value, the DH ratchet
   * advanced and the session is healthy. Reuse it. If it matches, the session has not
   * advanced and may need a fresh bundle.
   */
  sessionStateId: string;
}

/**
 * Interface for MessageRecord storage operations
 *
 * Used by SESAME manager to store sent messages for potential retry.
 *
 * The client timestamp assigned before encryption indexes a message. The
 * primary lookup method is getMessageRecord(sessionId, timestamp).
 */
export interface MessageRecordStore {
  /**
   * Store a message record after encryption. A record with the same
   * `sessionId` and `timestamp` is replaced. The store sets `createdAt` from
   * its clock on the first write and keeps that value on a replace, so the
   * value in `record` is not stored and a resend does not extend retention.
   */
  storeMessageRecord(record: MessageRecord): Promise<void>;

  /**
   * Get a message record by session and timestamp (PRIMARY lookup method).
   *
   * Per Signal Protocol, the client timestamp identifies a message.
   */
  getMessageRecord(sessionId: string, timestamp: number): Promise<MessageRecord | null>;

  /**
   * Delete a message record by session and timestamp.
   *
   * The client calls it after an E2EE delivery receipt from the recipient
   * device, for an expired record at a retry request, and for a record that
   * it must not resend: a null message, or a sender key distribution alone.
   */
  deleteMessageRecord(sessionId: string, timestamp: number): Promise<void>;

  /** Delete all expired message records older than maxAgeMs */
  deleteExpiredMessageRecords(maxAgeMs: number): Promise<number>;

  /** Clear all message records (for device re-registration) */
  clearAllMessageRecords(): Promise<number>;

  /** Delete all message records for a session */
  deleteMessageRecordsForSession(sessionId: string): Promise<number>;

  /**
   * Rewrite the plaintext of each record. `rewrite` returns the plaintext to
   * keep: the same string leaves the record as it is, another string
   * replaces the plaintext, and null deletes the record. A replaced record
   * keeps its `createdAt` and every other field. A record that another
   * write replaces between the read and the rewrite stays as that write
   * left it.
   *
   * @returns The number of records replaced or deleted
   */
  rewriteMessageRecords(rewrite: (record: MessageRecord) => string | null): Promise<number>;
}

// ============================================================================
// SEND LOG TYPES (resendable group content)
// ============================================================================

/**
 * One device that a logged message was sent to. The device can request the
 * content again with a retry request.
 */
export interface SendLogDevice {
  userId: string;
  deviceId: number;
}

/**
 * The content of one group send, kept for a resend to a device that could
 * not decrypt it. `clientMessageId` identifies the send. It is the Relay
 * operation ID of the group post.
 */
export interface SendLogPayload {
  clientMessageId: string;
  groupId: string;
  /** The client timestamp of the send, which a retry request names. */
  clientTimestamp: number;
  contentHint: ContentHint;
  /** The plaintext content of the send. */
  plaintext: Uint8Array;
  /**
   * The store clock when the store wrote the entry. Retention reads this
   * value, so an application-supplied timestamp never changes retention.
   */
  createdAt: number;
  /**
   * True after the send finished. A payload with no remaining recipient is
   * deleted only after the send finished, so a send in progress can still
   * add recipients.
   */
  sendComplete: boolean;
}

/** The content of a new send log entry. The store sets the other fields. */
export type NewSendLogPayload = Omit<SendLogPayload, 'createdAt' | 'sendComplete'>;

/**
 * One device that has not confirmed a logged send. The row authorizes a
 * resend to this exact device.
 */
export interface SendLogRecipient extends SendLogDevice {
  clientMessageId: string;
  /** The client timestamp of the send. A copy of the payload value, for lookup. */
  clientTimestamp: number;
  /** The number of resends to this device. It survives a restart. */
  responses: number;
}

/** A logged payload and the row of one recipient device. */
export interface SendLogEntry {
  payload: SendLogPayload;
  recipient: SendLogRecipient;
}

/** The state of a resend job. Only a `pending` job runs. */
export type SendLogResendJobState = 'pending' | 'posted' | 'abandoned';

/**
 * A persisted resend of logged content to one requesting device. A job
 * holds no plaintext. It names the logged entry.
 */
export interface SendLogResendJob {
  jobId: string;
  clientMessageId: string;
  requesterUserId: string;
  requesterDeviceId: number;
  /** The retry attempt ID of the request. */
  retryId: string;
  /** The Relay envelope ID of the retry request. */
  requestEnvelopeId: string;
  /**
   * The envelope that the requester could not decrypt. Only the job whose
   * resend answers the request attempt has it: when written, the job of
   * the first logged entry that the request names, and at the post, the
   * job of the first entry that the answer admits. Another job has none,
   * and its resend posts under a new ID.
   */
  failedEnvelopeId?: string;
  /** The store clock when the job was first written. */
  createdAt: number;
  attempts: number;
  state: SendLogResendJobState;
}

/**
 * Storage of resendable group content.
 *
 * The send log keeps the plaintext of each resendable group send with a row
 * for each recipient device, until that device confirms the message or the
 * entry expires. A recipient device that cannot decrypt the message asks
 * for it again, and only a device with a row gets the content.
 */
export interface SendLogStore {
  /**
   * Store a send log entry and its recipient rows in one transaction. An
   * entry with the same `clientMessageId` is replaced with its rows.
   */
  storeSendLogEntry(payload: NewSendLogPayload, recipients: readonly SendLogDevice[]): Promise<void>;

  /**
   * Add recipient rows to an entry. An existing row is kept unchanged. With
   * no entry, nothing is written.
   */
  appendSendLogRecipients(clientMessageId: string, recipients: readonly SendLogDevice[]): Promise<void>;

  /**
   * Mark the send finished. When no recipient row remains, the payload is
   * deleted.
   */
  markSendLogComplete(clientMessageId: string): Promise<void>;

  /** The entry of one send for one device, or null when the device has no row. */
  getSendLogEntry(clientMessageId: string, recipient: SendLogDevice): Promise<SendLogEntry | null>;

  /** Every entry for one device at one client timestamp, ordered by `clientMessageId`. */
  findSendLogEntries(recipient: SendLogDevice, clientTimestamp: number): Promise<SendLogEntry[]>;

  /** The remaining recipient rows of one send, ordered by user and device. */
  getSendLogRecipients(clientMessageId: string): Promise<SendLogRecipient[]>;

  /**
   * Delete the row of one device. When no row remains and the send is
   * finished, the payload is deleted. Returns true when a row was deleted.
   */
  deleteSendLogRecipient(clientMessageId: string, recipient: SendLogDevice): Promise<boolean>;

  /**
   * Delete the rows of one device at each of the client timestamps, with the
   * same payload rule as `deleteSendLogRecipient`. Returns the number of
   * deleted rows.
   */
  deleteSendLogRecipientsByTimestamp(
    recipient: SendLogDevice,
    clientTimestamps: readonly number[]
  ): Promise<number>;

  /**
   * Add one to the resend count of a row. Returns the new count, or null
   * when the device has no row.
   */
  incrementSendLogResendCount(clientMessageId: string, recipient: SendLogDevice): Promise<number | null>;

  /** Delete one entry and its rows. Returns true when an entry was deleted. */
  deleteSendLogEntry(clientMessageId: string): Promise<boolean>;

  /**
   * Delete each entry, and each resend job, that the store wrote more than
   * `maxAgeMs` ago. Returns the number of deleted entries.
   */
  deleteExpiredSendLog(maxAgeMs: number): Promise<number>;

  /** Delete every entry and resend job. Returns the number of deleted entries. */
  clearSendLog(): Promise<number>;

  /**
   * Store a resend job. A job with the same `jobId` is replaced. The store
   * sets `createdAt` from its clock on the first write and keeps that value
   * on a replace, so the value in `job` is not stored.
   */
  storeResendJob(job: SendLogResendJob): Promise<void>;

  /** One resend job, or null. */
  getResendJob(jobId: string): Promise<SendLogResendJob | null>;

  /** Every `pending` resend job, ordered by `createdAt`, then `jobId`. */
  getPendingResendJobs(): Promise<SendLogResendJob[]>;

  /** Set the final state of a resend job. With no job, nothing is written. */
  completeResendJob(jobId: string, state: Exclude<SendLogResendJobState, 'pending'>): Promise<void>;
}
