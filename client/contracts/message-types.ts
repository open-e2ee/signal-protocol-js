/**
 * Core message input/result/typing leaf types for SignalProtocolClient.
 *
 * Extracted from client/types.ts so content-adapter.ts and event-hook-types.ts
 * can reference them without forming type cycles with client/types.ts.
 */

/**
 * Minimal structured message input for SignalProtocolClient.send().
 * Matches the shape of DataMessage from the content layer without importing it.
 * Any object with a `timestamp` field (and no Blob/Uint8Array prototype) qualifies.
 */
export interface DataMessageInput {
  /**
   * The send timestamp, in milliseconds since the epoch. Default: the SDK
   * clock. A new send accepts a safe positive integer at most 5 minutes ahead
   * of the SDK clock and at most 24 hours behind it, and throws
   * `InvalidSendTimestampError` for any other value.
   *
   * Each send timestamp is unique per sender device. A new send with a
   * timestamp that a different send of the device used throws
   * `InvalidSendTimestampError` with the reason `already_used`. Without a
   * timestamp, the SDK picks a free one, and `SendResult.clientTimestamp`
   * gives it. A retry with the same `clientMessageId` keeps its timestamp.
   */
  timestamp?: number;
  [key: string]: unknown;
}

/**
 * Result from SignalProtocolClient.send()
 *
 * Provides uniform response regardless of content type (string/Blob) or
 * recipient type (user/group).
 */
export interface SendResult {
  /** Stable logical-send identifier used by the exact-ciphertext outbox. */
  clientMessageId: string;

  /** Server-assigned message ID for tracking and markAsRead() */
  messageId: string;

  /** Server timestamp when the relay accepted the message */
  timestamp: number;

  /**
   * The client timestamp of the send, in milliseconds since the epoch: the
   * timestamp that the application gave, or the timestamp that the SDK
   * picked. Each send timestamp is unique per sender device. A receipt names
   * the message by this timestamp, so store it with the outgoing message. A
   * retry with the same `clientMessageId` returns the same timestamp.
   */
  clientTimestamp: number;

  /**
   * Number of recipient devices that the relay accepted a copy of the message
   * for. Acceptance is not delivery: a device receives its copy when it next
   * reads its mailbox.
   */
  recipientDeviceCount: number;

  /**
   * True when the relay had already accepted every device post of this send,
   * so the send stored no new copy. This is the case when the application
   * calls `send()` again with the `clientMessageId` of a send whose posts the
   * relay accepted but whose result did not arrive. For a group send over a
   * group token, the shared post reports that the relay had already accepted
   * its fan-out, not that each destination stored a copy. The sender key
   * pre-messages of a group send do not count. Absent when a post did not
   * report it, as on a relay that does not report it.
   */
  duplicate?: boolean;

  /**
   * The earliest time, in milliseconds since the epoch, at which the relay
   * drops the copy of a device post that the device has not acknowledged.
   * The sender key pre-messages of a group send do not count. Absent when a
   * post did not report it.
   */
  expiresAt?: number;

  /**
   * For a group send over a group token, the number of destination devices
   * that the relay refused when it accepted the shared post. A refusal after
   * that acceptance is not counted. Absent for any other send, and when the
   * relay does not report it.
   */
  refusedDestinationCount?: number;

  /**
   * True when the relay accepted the send for every recipient device but the
   * copies for this account's other devices are not posted yet. The send is
   * delivered. Call `send()` again with the same `clientMessageId` before the
   * posting deadline of the send to post the pending copies. No sync post
   * starts at or after that deadline, and a replay of such a send returns
   * `syncPending` again. Absent when the copies were posted or none were due.
   */
  syncPending?: true;

  /** Group ID if sent to a group */
  groupId?: string;

  // Attachment-specific fields (only present for blob sends)
  /** Opaque remote object identifier for the encrypted attachment */
  storageId?: string;

  /** Base64-encoded AES-256 master key */
  aesKey?: string;

  /** Segment size for streaming AEAD format */
  segmentSize?: number;

  /** Base64-encoded SHA-256 digest for the encrypted blob */
  digest?: string;

  /** MIME content type for the encrypted media */
  contentType?: string;
}

/**
 * Typing-indicator action enum.
 *
 * Typing indicators are application-layer messages that use the same
 * encrypted messaging channel as regular messages, but are:
 * - Transient (not persisted)
 * - Real-time only (not queued if recipient offline)
 * - Privacy-respecting (mutual opt-in required)
 */
export enum TypingAction {
  /** User started typing */
  STARTED = 0,
  /** User stopped typing (cleared input, sent message, or navigated away) */
  STOPPED = 1,
}
