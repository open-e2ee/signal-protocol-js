/**
 * High-level Signal Protocol client and internal manager contracts.
 */

import type { PublicKey, Ciphertext, PreKeyBundle, IdentityType } from '../keys';

import type { SessionRecord } from './session';
import type { ProtocolAddress } from './address';

import type { Logger } from '../logger';
import type { ContentRecoveryStatus } from './protocol-config';
import type { SignalProtocolRelayConnectionState, Unsubscribe } from '../remote/signal-relay/types';
import type { ReceiveWorkSeed } from './receive-work';
import type { SendLogDevice } from './send-log';

/**
 * Result of one prekey rotation.
 *
 * Each boolean is true when the rotation published that kind of key for any
 * identity type. `errors` holds one message per identity type whose rotation
 * failed; the other identity types still complete.
 */
export interface PreKeyRotationResult {
  /** Whether the rotation published a new EC signed prekey */
  signedRotated: boolean;
  /** Whether the rotation published a new KEM last-resort prekey */
  kyberRotated: boolean;
  /** Whether the rotation published a fresh one-time prekey batch */
  oneTimeReplenished: boolean;
  /** One message per failed identity type (non-fatal) */
  errors: string[];
}

/**
 * High-level encrypted messaging client interface.
 *
 * All methods accept a ProtocolAddress (userId + deviceId) instead of
 * string sessionId. This provides type safety and prevents format errors.
 *
 * @example
 * ```typescript
 * import { ProtocolAddress } from '@open-e2ee/signal-protocol-sdk';
 *
 * const bob = ProtocolAddress.create('bob', 1);
 * const encrypted = await signal.encryptMessage(bob, 'Hello!');
 * ```
 */
export interface SignalProtocolClient {
  // ============================================================================
  // IDENTITY PROPERTIES
  // ============================================================================

  /**
   * User ID for this client instance
   */
  readonly userId: string;

  /**
   * Device ID for this client instance (1 = primary, 2-5 = linked)
   */
  readonly deviceId: number;

  /**
   * Resolved logger for this client instance.
   *
   * This is the client-scoped logger used throughout the Signal Protocol runtime.
   */
  readonly logger: Required<Logger>;

  /**
   * Whether this client keeps resendable content to answer retry requests.
   *
   * The client decides at creation, from the `protection` that the local
   * store declares and from `protocol.contentRecovery`. When `enabled` is
   * false, `reason` says why, and the client deletes any resendable content
   * that the store already holds.
   */
  readonly contentRecoveryStatus: ContentRecoveryStatus;

  // ============================================================================
  // LIFECYCLE METHODS
  // ============================================================================

  /**
   * Register an event hook for Signal Protocol events
   *
   * Allows post-construction hook registration for flexibility.
   * Useful when the app needs to construct storage or content services after the
   * Signal Protocol client exists.
   *
   * @param name - Hook name
   * @param callback - Hook callback function
   *
   * @example
   * ```typescript
   * signal.registerHook('onMessageDecrypted', async (envelope) => {
   *   await contentManager.storeMessage(envelope);
   * });
   * ```
   */
  registerHook(name: string, callback: (...args: unknown[]) => void | Promise<void>): void;

  /**
   * Start the relay subscription for receiving encrypted messages.
   *
   * Startup is explicit so applications can register hooks before delivery
   * starts. A call while `stop()` runs is refused and logged; start again
   * after `stop()` resolves.
   */
  startRelaySubscription(): void;

  /**
   * Stop the relay subscription
   *
   * Pauses message processing without destroying client state. It first
   * starts the send of the delivery receipts that wait in a batch. `stop()`
   * holds the receipt batches from its first flush until it clears its
   * tracking state. During the hold, `stopRelaySubscription()` does not send
   * them. `stop()` sends the batches that wait at each of its flushes and
   * drops a batch made during the hold after its last flush.
   * Use when app backgrounds to let background task handle messages.
   * Call startRelaySubscription() to resume when app foregrounds.
   * `bindSignalProtocolRelayLifecycle` and the `useSignalProtocolRelayLifecycle` hook make both calls
   * from the app state.
   */
  stopRelaySubscription(): void;

  /**
   * The connection state of the relay subscription.
   *
   * It reads `stopped` before `startRelaySubscription()`, after
   * `stopRelaySubscription()`, and when no relay is configured.
   * Use it for a local indicator of this device's connection.
   */
  readonly relayConnectionState: SignalProtocolRelayConnectionState;

  /**
   * Subscribe to relay connection transitions.
   *
   * The listener receives each new state once. Read
   * `relayConnectionState` for the current state.
   *
   * @param listener - Callback for each transition
   * @returns Unsubscribe function
   */
  subscribeRelayConnectionState(
    listener: (state: SignalProtocolRelayConnectionState) => void
  ): Unsubscribe;

  /**
   * Stop the client and cleanup resources
   *
   * Call this on logout or app shutdown. It first sends each delivery
   * receipt batch that waits, once. Then it waits for delivery receipt
   * sends, including their app hooks, until one deadline 5 s after `stop()`
   * starts. It waits for each receipt send that is in progress when `stop()`
   * starts, except a send that an earlier `stop()` stopped, and for the
   * sends that it starts. A delivery that finishes during the wait batches
   * its receipt. At the end of each wait, `stop()` sends the batches that
   * wait and waits for those sends until the same deadline. It does this
   * again while the deadline is not past. `stop()` holds the receipt batches
   * from its first flush until it clears its tracking state. During the
   * hold, `stopRelaySubscription()` does not send them, and `stop()` drops a
   * receipt batched after its last flush. At the deadline it stops each
   * receipt send that is left: a send that waits in an app hook stops, and
   * that receipt is not sent. A send that is in its relay call at the
   * deadline is waited for, and that receipt can still be sent. It also
   * resolves after the SDK work of the relay deliveries and retry requests
   * in progress finishes. Apart from the receipt wait, it does not wait for
   * app hooks, so a hook can await `stop()`. A hook of a delivery receipt
   * send that awaits `stop()` holds `stop()` until the deadline. `stop()`
   * does not wait for read and viewed receipt sends. When a hook returns
   * after `stop()`, the SDK drops the work after the hook and writes nothing
   * more. The relay delivers the envelope again after the next start.
   *
   * A call to `startRelaySubscription()` while `stop()` runs is refused and
   * logged; start again after `stop()` resolves. A `stop()` call that
   * overlaps a running `stop()` waits for it and settles as it settles.
   */
  stop(): Promise<void>;


  // ============================================================================
  // KEY ROTATION
  // ============================================================================

  /**
   * Rotate the device's prekeys in one publication.
   *
   * One inventory read decides whether the EC signed prekey, the KEM
   * last-resort prekey, or a one-time prekey batch is due. Signed keys rotate
   * once they are older than the configured refresh interval
   * ({@link KEY_REFRESH_INTERVAL_MS_DEFAULT}, 2 days by default). One-time
   * prekeys refill when a server count is below the threshold. Nothing due
   * costs one read and no publication, so the method is safe to call often.
   */
  rotatePreKeys(): Promise<PreKeyRotationResult>;

  /** Explicitly rotate the account-level relay identity with compare-and-swap. */
  rotateAccountIdentity(
    expectedCurrentCommitment: Uint8Array,
    identityType?: IdentityType
  ): Promise<void>;

  // ============================================================================
  // HIGH-LEVEL SEND API
  // ============================================================================

  /**
   * Send content to a recipient
   *
   * This is the primary API for sending encrypted content.
   * Automatically handles:
   * - Group vs user detection (Signal Protocol V2 prefix)
   * - Content type routing (DataMessageInput, string, Uint8Array)
   * - Multi-device fan-out
   * - Sender key distribution for groups
   *
   * @param recipientId - Prefixed group ID or userId for direct messages
   * @param content - DataMessageInput, string, or raw Uint8Array bytes
   * @param options - Optional send options
   * @returns SendResult with messageId, timestamp, recipientDeviceCount
   *
   * @example
   * ```typescript
   * import { createGroupId } from '@open-e2ee/signal-protocol-sdk/groups';
   *
   * // Send to group (use createGroupId helper)
   * await signal.send(createGroupId(groupId), content);
   *
   * // Send to user
   * await signal.send(userId, content);
   *
   * // Send raw bytes
   * await signal.send(recipient, new Uint8Array([...]));
   * ```
   */
  send(
    recipientId: string,
    content: import('../client/contracts/types').DataMessageInput | string | Uint8Array,
    options?: import('../client/contracts/types').SendOptions
  ): Promise<import('../client/contracts/types').SendResult>;

  /**
   * Post a send again, as a new message, after it ended at its posting
   * deadline without acceptance.
   *
   * Call it only for a send whose `send()` threw `SendAcceptanceUnknownError`
   * or `SendNeverAcceptedBySignalProtocolRelayError`, or whose `onSendOutcome` event gave
   * `failed` or `acceptance-unknown`. The resend keeps the `clientMessageId`,
   * the client timestamp and the content of the send. It encrypts the content
   * again for each recipient device that the Relay did not accept, and posts
   * each copy under the message ID `<clientMessageId>:manual:N`, N from 1. The
   * receive queue of a recipient device that already holds the message drops
   * the copy by its sender and its client timestamp, from any device of the
   * sender. The drop needs the timestamp that the content adapter reads from
   * the message. Content with no timestamp, such as raw string or byte
   * content, takes no drop key, and a recipient that holds it receives the
   * copy again. The recipient records the message with the completion of its
   * receive record, or, when a receipt is due, right after the receipt-due
   * write and again with the completion of the receipt. The record expires
   * after 60 days. The caller-origin receive path gives every decrypted
   * message to the caller, and a caller that keeps its own records removes a
   * copy itself.
   *
   * Only a send younger than 30 days takes a new resend. An open resend of
   * an older send still posts until its own deadline.
   *
   * The resend is a new Relay operation with its own operation epoch, so the
   * Relay can charge a resend as a new message. It has its own posting
   * deadline, 24 hours after the call. Until that deadline, a later call
   * posts the same resend again, and the SDK send driver posts it again
   * after a restart. At the deadline it ends: `onSendOutcome` reports its end
   * once, with `manualResend` set. With `acceptance-unknown`, the resend
   * might have arrived.
   *
   * The content must still be stored: the message record of the send, or
   * its send log entry for a resendable group send. A resend of a group send
   * posts the content of its send log entry, so each copy carries the group
   * context of the original send, not the current one.
   *
   * @param clientMessageId - The `clientMessageId` of the send
   * @returns The result of the resend when the Relay accepted each device
   * @throws SendAcceptanceUnknownError or SendNeverAcceptedBySignalProtocolRelayError when
   *   the resend ends at its posting deadline
   * @throws Error when the send is unknown, still open or completed, when
   *   the Relay accepted each recipient device, when the content is gone, or
   *   when the send is 30 days old or older and has no open resend
   */
  resendMessage(clientMessageId: string): Promise<import('../client/contracts/types').SendResult>;

  /**
   * Delete the resendable content of one group send.
   *
   * The client keeps the content of a resendable group send to answer a
   * retry request, until each recipient device confirms it with an E2EE
   * delivery receipt or the retention ends. Call this method when the
   * application deletes the message, so a later retry request gets no
   * content. The method does not delete pairwise message records.
   *
   * @param clientMessageId - The `clientMessageId` of the send
   * @returns True when the client held content for the send
   */
  forgetSentContent(clientMessageId: string): Promise<boolean>;

  /**
   * The recipient devices of a resendable group send that have not
   * confirmed it with an E2EE delivery receipt.
   *
   * A device leaves the list when its E2EE delivery receipt arrives. A Relay
   * delivery receipt does not remove it, because a device also acknowledges
   * a copy that it could not decrypt. The list is empty after the retention
   * ends, after `forgetSentContent`, and for a send that the client did not
   * log.
   *
   * @param clientMessageId - The `clientMessageId` of the send
   */
  getPendingRecipients(clientMessageId: string): Promise<SendLogDevice[]>;

  /**
   * Encrypt and upload an attachment without sending a standalone message.
   *
   * Used by higher-level content types that want to carry attachment metadata
   * atomically inside another message payload.
   */
  uploadAttachment(
    data: Uint8Array,
    options: import('../client/contracts/types').SendOptions & { mimeType: string }
  ): Promise<import('../client/contracts/types').PreparedAttachmentUpload>;

  /**
   * Download, verify, and decrypt an uploaded attachment pointer.
   *
   * The client validates pointer metadata, verifies the encrypted blob digest,
   * and only returns plaintext after streaming AEAD authentication succeeds.
   */
  downloadAttachment(
    attachment: import('../attachments/types').MediaAttachmentPointer,
    options?: import('../client/contracts/types').AttachmentTransferOptions
  ): Promise<import('../client/contracts/types').DownloadedAttachment>;

  /**
   * Delete the encrypted remote object referenced by an attachment pointer.
   *
   * This only touches the remote object store. The application must delete
   * app-owned local message rows and local media caches.
   */
  deleteRemoteAttachment(
    attachment: import('../attachments/types').MediaAttachmentPointer,
    options?: Pick<import('../client/contracts/types').AttachmentTransferOptions, 'signal' | 'onProgress'>
  ): Promise<void>;

  // ============================================================================
  // ENCRYPTION OPERATIONS
  // ============================================================================

  /**
   * Encrypt a message for a remote address
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param plaintext - Message to encrypt
   */
  encryptMessage(remoteAddress: ProtocolAddress, plaintext: string): Promise<Ciphertext>;

  /**
   * Decrypt a message from a remote address
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param ciphertext - Message to decrypt
   */
  decryptMessage(remoteAddress: ProtocolAddress, ciphertext: Ciphertext): Promise<string>;

  /**
   * Process an incoming encrypted message envelope.
   *
   * The receive helper for an application that pulls envelopes itself. It
   * decrypts the envelope and commits its content as a receive record with
   * the ratchet step, then decides the group of the content. Handles
   * decryption and automatically sends SESAME retry requests on retryable
   * failures. The content stays recoverable until the application calls
   * `completeReceive`, or until `onPersist` resolves.
   *
   * The outcome tells the caller what to do with the envelope:
   *
   * - `processed`: give the content to the application, then acknowledge
   *   the envelope. A redelivery of the envelope before `completeReceive`
   *   returns the same outcome again with no second decrypt. A second
   *   `completeReceive` is a no-op.
   * - `pending`: the content is stored and the client resumes it, for
   *   example when its group state must update first. Acknowledge the
   *   envelope. When the group updates, the client decides the content
   *   again, and `listPendingReceives({ ready: true })` then lists it.
   * - `duplicate`: this client processed the envelope, or the application
   *   already has the content of the failed envelope of a retry request.
   *   The client acknowledged the envelope.
   * - `null-message`: the envelope carries no content for the application.
   *   It is a null message, or a `GroupKeySync` from an own device that the
   *   client consumed. The client consumes a null message when the content
   *   adapter reports `nullMessage: true`, and a custom adapter must report
   *   it for its own null encoding. The client acknowledged it. A null
   *   message for a failed envelope marks that envelope processed, so a
   *   redelivery of it is dropped, but a content resend for it that comes
   *   later still gives its content.
   * - `denied`: the client refused the content. The ratchet step is spent,
   *   so no resend can repair it. `onDecryptionError` ran, except for a
   *   group that the user blocked (reason `blocked`), which has no report.
   *   The client acknowledged the envelope. Content from another account that carries
   *   a sync message is denied in any envelope.
   * - `refused`: the receive queue has no room. Nothing is decrypted or
   *   stored. Do not acknowledge the envelope. Give it again later.
   *
   * The stored receives count toward `protocol.receiveQueue` and expire
   * after 30 days, with `onReceiveExpired`.
   *
   * A group message that fails with a retryable error gets a retry request
   * and is acknowledged, as a pairwise message is. A message with the
   * Implicit content hint gets no request and is acknowledged.
   *
   * A retry request follows the sealed sender delivery mode. With a relay
   * and the access key of the sender, the client posts it sealed. Otherwise
   * the client posts it identified only when the mode permits it. In
   * `'required'` mode a retry request that cannot be sealed is not posted:
   * it stays pending until its deadline. The `sendRetryRequest` callback
   * gets an identified envelope, so the client calls it only when the mode
   * permits identified delivery.
   *
   * A `retry_request` envelope holds no plaintext. This method rejects it,
   * identified or sealed, and sends no retry request. Give it to
   * `receiveIncomingEnvelopes`, which handles it.
   *
   * A failed envelope that this client asked a resend for, and each resend
   * or null message for it, gives content at most once on both receive
   * paths.
   *
   * A resend that brings only the sender key of a failed group message
   * gives no content. It does not mark the failed envelope processed, so a
   * redelivery of that envelope decrypts with the key. A resend that brings
   * the content beside the key gives that content and marks the failed
   * envelope processed.
   *
   * A resend or null message that fails to decrypt, or whose seal fails to
   * open, asks again for its failed envelope under the same retry ID. When
   * the processed record of the failed envelope fails to store after a
   * decrypt, the client writes a warning with the behavior
   * RETRY_FULFILL_WRITE_FAILED, as on every receive path, and this method
   * still returns the outcome. A redelivery of the failed envelope or of
   * another family member can then give the content again. When a
   * processed record of a null message or of its failed envelope fails to
   * store, the client writes a warning with the behavior
   * RETRY_NULL_WRITE_FAILED, as on every receive path, and this method
   * still returns `null-message`. A redelivery of the failed envelope can
   * then give the content.
   *
   * This method never throws `GroupResendDeferredError`, because it
   * rejects a retry request.
   * `receiveIncomingEnvelopes` reports a deferred retry request in
   * `failedMessageIds`, so the Relay keeps the request.
   *
   * @param envelope - The encrypted message envelope
   * @param options - Transport callbacks for background (no relay)
   *   scenarios, and `onPersist`
   * @returns The receive outcome
   * @throws EncryptionError after sending retry request if decryption fails
   * @throws EncryptionError INVALID_CIPHERTEXT for a `retry_request` envelope,
   *   identified or sealed
   *
   * @example
   * ```typescript
   * const outcome = await signal.processIncomingEnvelope(envelope, {
   *   // Background (the client has no relay)
   *   sendRetryRequest: async (envelope) => {
   *     // Post the retry_request envelope like any other envelope.
   *     await backgroundSignalProtocolRelay.send(envelope);
   *   },
   *   // The client completes the receive when the content is stored.
   *   onPersist: (processed) => db.saveMessage(processed.messageId, processed.plaintext),
   * });
   * if (outcome.kind !== 'refused') await backgroundSignalProtocolRelay.acknowledge(envelope.id);
   * ```
   */
  processIncomingEnvelope(
    envelope: import('../client/contracts/types').IncomingEnvelope,
    options?: import('../client/contracts/types').ProcessEnvelopeOptions
  ): Promise<import('../client/contracts/types').ReceiveOutcome>;

  /**
   * Complete a helper receive: delete its receive record and mark its
   * envelope processed. Call it after the application stored the content
   * of a `processed` outcome. An unknown or completed message ID is a no-op.
   *
   * @param messageId - The `messageId` of the `processed` outcome
   */
  completeReceive(messageId: string): Promise<void>;

  /**
   * List the stored receives in arrival order, one page at a time. A receive
   * whose content the application has, and whose receipt waits, is not
   * listed.
   *
   * @param query - `ready` lists only the helper receives whose content
   *   waits for `completeReceive`. `after` is the `next` value of the page
   *   before. `limit` is the page size, 100 by default.
   * @returns The page, and `next` when a later page can follow
   * @throws Error when `after` is not a `next` value or `limit` is not a
   *   positive integer
   */
  listPendingReceives(query?: {
    ready?: boolean;
    after?: string;
    limit?: number;
  }): Promise<{ items: import('../client/contracts/types').PendingReceive[]; next?: string }>;

  /**
   * Remove one stored receive that the application gives up on, such as a
   * receive whose `onMessageDecrypted` hook fails at each start. The client
   * deletes the receive and marks its envelope processed, so a redelivery
   * of the envelope is a duplicate. The call sends no receipt, calls no
   * hook, and runs no `onReceiveExpired`. A hook call that already started
   * for the receive still runs, and no receipt follows it.
   *
   * @param messageId - The `messageId` of a receive that
   *   `listPendingReceives` lists
   * @returns The removed receive, or null when the client removed nothing:
   *   no listed receive has the ID, or another path wrote the receive during
   *   the call and again after one read
   */
  discardPendingReceive(
    messageId: string
  ): Promise<import('../client/contracts/types').PendingReceive | null>;

  /**
   * Run one pass of the receive queue now, and stop between records at the
   * deadline. A host that wakes for a push calls it after it acknowledged
   * the pulled envelopes.
   *
   * @param options - `deadlineMs` bounds the pass. With no deadline, the
   *   pass runs until each record is handled.
   * @returns The receives that the pass handled, and the receives that
   *   still wait
   */
  processPendingReceives(options?: {
    deadlineMs?: number;
  }): Promise<{ processed: number; remaining: number }>;

  /**
   * Decrypt one envelope with no receive record.
   *
   * The decrypt installs a sender key distribution that the content
   * carries, and checks that a managed group context binds to the group of
   * the transport. It stores no content, decides no group state, and sends
   * no receipt.
   *
   * Warning: the decrypt spends the ratchet step. When the application
   * loses the returned plaintext, no later decrypt of the envelope gives it
   * again. Use `processIncomingEnvelope`, which keeps the content until the
   * application completes the receive.
   *
   * @param envelope - The encrypted message envelope
   * @returns The plaintext as its sender gave it, and the group context of
   *   managed-group content
   * @throws EncryptionError when the decrypt fails, and INVALID_CIPHERTEXT
   *   for a `retry_request` envelope, identified or sealed
   * @throws GroupReceiveRefusedError when the group context is malformed or
   *   names another group than the transport
   */
  decryptEnvelope(envelope: import('../client/contracts/types').IncomingEnvelope): Promise<{
    plaintext: string;
    groupContext?: import('../client/contracts/content-adapter').GroupContentContext;
  }>;

  /**
   * Encrypt file blob with two-layer encryption
   * Returns encrypted blob and encrypted key
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param fileBlob - File data to encrypt
   * @param mimeType - Optional MIME type for the file
   * @throws EncryptionError with `BINARY_BLOB_UNAVAILABLE` when the runtime's
   * `Blob` cannot hold bytes, as on React Native. Use `streamingEncrypt` from
   * `@open-e2ee/signal-protocol-sdk/files` there.
   */
  encryptFile(
    remoteAddress: ProtocolAddress,
    fileBlob: Blob,
    mimeType?: string
  ): Promise<{ encryptedBlob: Blob; keyId: string; encryptedKey: Ciphertext }>;

  /**
   * Decrypt file blob
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param encryptedBlob - Encrypted file data
   * @param encryptedKey - Encrypted file key
   * @throws EncryptionError with `BINARY_BLOB_UNAVAILABLE` when the runtime's
   * `Blob` cannot hold bytes, as on React Native. The key message stays
   * unconsumed. Use `streamingDecrypt` from `@open-e2ee/signal-protocol-sdk/files`
   * there.
   */
  decryptFile(
    remoteAddress: ProtocolAddress,
    encryptedBlob: Blob,
    encryptedKey: Ciphertext
  ): Promise<Blob>;

  /**
   * Check if a session exists for a remote address
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   */
  hasSession(remoteAddress: ProtocolAddress): Promise<boolean>;

  /**
   * Establish a new session using remote party's prekey bundle
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param prekeyBundle - Remote party's prekey bundle from server
   */
  establishSession(remoteAddress: ProtocolAddress, prekeyBundle: PreKeyBundle): Promise<void>;

  /**
   * Delete session (for session reset)
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   */
  deleteSession(remoteAddress: ProtocolAddress): Promise<void>;

  /**
   * Get health status for encryption sessions with a specific user.
   *
   * Checks session existence, key validity, key freshness, and expiration.
   * This is a client-side check that does not require server calls.
   *
   * @param userId - The user ID to check session health for
   * @returns SessionHealthResult with status and detailed diagnostics
   */
  getSessionHealth(userId: string): Promise<import('../client/contracts/types').SessionHealthResult>;

  // ============================================================================
  // GROUP MESSAGING (Sender Keys)
  // ============================================================================

  /**
   * Create a new sender key for group messaging
   *
   * @param groupId - Group identifier
   * @returns Sender key ID and distribution message to share with group members
   */
  createGroupSenderKey(
    groupId: string
  ): Promise<{
    senderKeyId: string;
    distributionMessage: import('../internal/protocol/sender-keys').SenderKeyDistributionMessage;
  }>;

  /**
   * Process a sender key distribution message from another group member
   *
   * @param groupId - Group identifier
   * @param senderId - Sender's user ID
   * @param senderDeviceId - Sender's device ID
   * @param message - Distribution message containing the sender key
   */
  processGroupSenderKeyDistribution(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    message: import('../internal/protocol/sender-keys').SenderKeyDistributionMessage
  ): Promise<void>;

  /**
   * Encrypt a message for group using sender key (O(1) encryption)
   *
   * This primitive adds no group context and checks no group master key.
   * Unless the plaintext carries a group context, a
   * `processIncomingEnvelope` receiver denies the output for a managed
   * group. A receiver with a `groups` config gives the reason
   * `legacy-no-context`, or `blocked` when the group is blocked. A receiver
   * with no `groups` config refuses the output with a
   * `GroupReceiveRefusedError` of reason `configuration`. Send managed group
   * content with `send`. A caller that delivers the bytes itself decrypts
   * them with `decryptEnvelope`, as a `sender_key` envelope.
   *
   * @param groupId - Group identifier
   * @param plaintext - Message to encrypt
   * @returns Framed SenderKeyMessage bytes
   */
  encryptGroupMessage(groupId: string, plaintext: string): Promise<Uint8Array>;

  /**
   * Rotate sender key for a group (forward secrecy on membership changes)
   *
   * @param groupId - Group identifier
   * @returns New sender key ID and distribution message
   */
  rotateGroupSenderKey(
    groupId: string
  ): Promise<{
    senderKeyId: string;
    distributionMessage: import('../internal/protocol/sender-keys').SenderKeyDistributionMessage;
  }>;

  /**
   * Delete sender key when leaving a group
   *
   * @param groupId - Group identifier
   */
  deleteGroupSenderKey(groupId: string): Promise<void>;

  /**
   * Check if we have a sender key for a group
   *
   * @param groupId - Group identifier
   * @returns True if sender key exists
   */
  hasGroupSenderKey(groupId: string): Promise<boolean>;

  /**
   * Get the current sender key distribution message for a group
   *
   * @param groupId - Group identifier
   * @returns Distribution message or null if no key exists
   */
  getGroupSenderKeyDistribution(
    groupId: string
  ): Promise<import('../internal/protocol/sender-keys').SenderKeyDistributionMessage | null>;

  /**
   * Distribute sender key to a specific user via pairwise encryption
   *
   * @param groupId - Group identifier
   * @param recipientUserId - Recipient user ID to distribute key to
   */
  distributeSenderKeyToUser(groupId: string, recipientUserId: string): Promise<void>;

  /**
   * Distribute sender key to all group members
   *
   * @param groupId - Group identifier
   * @param memberUserIds - Array of all member user IDs
   */
  distributeGroupSenderKey(groupId: string, memberUserIds: string[]): Promise<void>;

  /**
   * Handle group membership change with appropriate sender key actions
   *
   * @param groupId - Group identifier
   * @param change - Type of membership change
   * @returns Distribution message if rotation occurred
   */
  handleGroupMembershipChange(
    groupId: string,
    change: 'member_added' | 'member_removed' | 'metadata_changed'
  ): Promise<{
    rotated: boolean;
    distributionMessage?: import('../internal/protocol/sender-keys').SenderKeyDistributionMessage;
  }>;

  // ============================================================================
  // READ RECEIPTS
  // ============================================================================

  /**
   * Send read receipt to original message sender (all devices)
   *
   * Called when the user views messages in a conversation.
   * Similar to delivery receipts but indicates message was actually read.
   * Multi-device: fans out to all known devices for the sender.
   *
   * @param recipientUserId - Original sender's user ID
   * @param timestamps - Server timestamps of the messages the user read
   */
  sendReadReceipt(recipientUserId: string, timestamps: number[]): Promise<void>;

  /**
   * Send viewed receipt to original message sender (all devices).
   *
   * Used for content where "opened" matters semantically, such as view-once
   * attachments. This follows the same privacy gate as read receipts.
   */
  sendViewedReceipt(recipientUserId: string, timestamps: number[]): Promise<void>;

  /**
   * Sync local read state to the account's other linked devices.
   *
   * This is separate from read receipts: it updates our own devices so they
   * stay in sync even when the configuration disables remote read receipts.
   */
  syncReadToLinkedDevices(
    entries: import('../client/contracts/content-adapter').ReadSyncEntryInput[]
  ): Promise<void>;

  /**
   * Sync a local view-once open event to the account's other linked devices.
   *
   * This is account-local device state, not a sender-facing receipt.
   */
  syncViewOnceOpenToLinkedDevices(
    entry: import('../client/contracts/content-adapter').ViewOnceOpenSyncInput
  ): Promise<void>;

  /**
   * Sync a local media attachment delete event to the account's other linked devices.
   *
   * This is account-local device state, not a sender-facing receipt. The app
   * remains responsible for applying the delete to its local media cache.
   *
   * The `deletedAt` time is the epoch of the sync. The SDK accepts a safe positive
   * integer at most 5 minutes ahead of the SDK clock and at most 24 hours
   * behind it, and throws `InvalidSendTimestampError` for any other value
   * before it posts. The SDK does not reserve this time as a send timestamp,
   * so a send or another sync can use the same time.
   */
  syncMediaAttachmentDeleteToLinkedDevices(
    entry: import('../client/contracts/content-adapter').MediaAttachmentDeleteSyncInput
  ): Promise<void>;

  /**
   * Sync account-level communication/privacy configuration to linked devices.
   *
   * This holds linked-device state, not a sender-facing receipt. It should carry
   * the current local snapshot for supported fields.
   */
  syncConfigurationToLinkedDevices(
    configuration: import('../client/contracts/content-adapter').ConfigurationSyncInput
  ): Promise<void>;

  /**
   * Sync local username and username-link state to linked devices.
   *
   * This is account-local state, not sender-facing content.
   */
  syncUsernameStateToLinkedDevices(
    usernameState: import('../client/contracts/content-adapter').UsernameStateSyncInput
  ): Promise<void>;

  /**
   * Sync learned recipient username metadata to linked devices.
   *
   * Remote usernames are transient lookup data, but once learned on one device
   * they should be available on the account's other linked devices.
   *
   * The `learnedAt` time is the epoch of the sync. The SDK accepts a safe positive
   * integer at most 5 minutes ahead of the SDK clock and at most 24 hours
   * behind it, and throws `InvalidSendTimestampError` for any other value
   * before it posts. The SDK does not reserve this time as a send timestamp,
   * so a send or another sync can use the same time.
   */
  syncRecipientUsernameToLinkedDevices(
    recipientUsername: import('../client/contracts/content-adapter').RecipientUsernameSyncInput
  ): Promise<void>;

  /**
   * Sync explicit safety-number verification state to the account's other linked devices.
   *
   * Only explicit `verified` and cleared-to-`default` states belong here.
   * Conflict and untrusted state is still derived locally from identity-key changes.
   *
   * Each other device of the account applies the state to its pinned identity
   * of `targetUserId` when it receives the sync, only when `identityKey` is
   * that pinned identity. See `VerificationStateSyncInput`.
   *
   * The `changedAt` time is the epoch of the sync. The SDK accepts a safe positive
   * integer at most 5 minutes ahead of the SDK clock and at most 24 hours
   * behind it, and throws `InvalidSendTimestampError` for any other value
   * before it posts. The SDK does not reserve this time as a send timestamp,
   * so a send or another sync can use the same time.
   */
  syncVerificationStateToLinkedDevices(
    verificationState: import('../client/contracts/content-adapter').VerificationStateSyncInput
  ): Promise<void>;

  /**
   * Sync task-notification acknowledgment state to the account's other linked devices.
   *
   * This is app-level linked-device notification state, not sender-facing content.
   *
   * The `acknowledgedAt` time is the epoch of the sync. The SDK accepts a safe positive
   * integer at most 5 minutes ahead of the SDK clock and at most 24 hours
   * behind it, and throws `InvalidSendTimestampError` for any other value
   * before it posts. The SDK does not reserve this time as a send timestamp,
   * so a send or another sync can use the same time.
   */
  syncTaskNotificationAckToLinkedDevices(
    input: Omit<
      import('../client/contracts/content-adapter').TaskNotificationAckSyncInput,
      'acknowledgedOnDevice'
    >
  ): Promise<void>;

  /**
   * Sync the current blocked-recipient snapshot to linked devices.
   *
   * The full current snapshot replaces the local linked-device projection
   * instead of applying deltas.
   *
   * The `syncedAt` time is the epoch of the sync. The SDK accepts a safe positive
   * integer at most 5 minutes ahead of the SDK clock and at most 24 hours
   * behind it, and throws `InvalidSendTimestampError` for any other value
   * before it posts. The SDK does not reserve this time as a send timestamp,
   * so a send or another sync can use the same time.
   */
  syncBlockedRecipientsToLinkedDevices(
    blocked: import('../client/contracts/content-adapter').BlockedRecipientsSyncInput
  ): Promise<void>;

  /**
   * Send typing indicator to conversation recipient
   *
   * Typing indicators are application-layer messages that:
   * - Use the same encrypted channel as regular messages
   * - Are NOT stored on the server (transient)
   * - Respect privacy settings (mutual opt-in required)
   *
   * @param recipientUserId - Recipient's user ID
   * @param recipientDeviceId - Recipient's device ID
   * @param conversationId - The conversation ID
   * @param action - Whether user STARTED or STOPPED typing
   * @param groupId - Optional group ID for group conversations
   */
  sendTypingIndicator(
    recipientUserId: string,
    recipientDeviceId: number,
    conversationId: string,
    action: import('../client/contracts/types').TypingAction,
    groupId?: string
  ): Promise<void>;
}

/**
 * Contract of the internal protocol manager. Not a supported application
 * extension point.
 *
 * @hidden
 */
export interface SignalProtocolManager {
  /**
   * Initialize identity keys on first launch
   * @param identityTypes - Identity types to generate keys for (defaults to ['aci', 'pni'])
   */
  initialize(identityTypes?: readonly IdentityType[]): Promise<void>;

  /**
   * Set local user and device identity.
   *
   * Call this before any session operations (encrypt/decrypt).
   * generatePreKeyBundle normally calls it. Callers can also call it directly
   * when keys already exist and do not need regeneration.
   *
   * @param userId - User ID for this client
   * @param deviceId - Device ID (1 for primary, 2-5 for linked devices)
   */
  setLocalIdentity(userId: string, deviceId: number): void;

  /**
   * Generate and upload prekey bundle
   * @param userId - Local user's ID
   * @param deviceId - Local device's ID (required, no default)
   * @param identityType - 'aci' or 'pni' (defaults to 'aci')
   */
  generatePreKeyBundle(
    userId: string,
    deviceId: number,
    identityType?: IdentityType
  ): Promise<void>;

  /**
   * Start a new session with a remote party
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param prekeyBundle - Remote user's prekey bundle
   */
  startSession(
    remoteAddress: ProtocolAddress,
    prekeyBundle: PreKeyBundle,
    recipientIdentityType?: IdentityType
  ): Promise<void>;

  /**
   * Encrypt a message using existing session
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param plaintext - Message to encrypt
   */
  encrypt(remoteAddress: ProtocolAddress, plaintext: string): Promise<Ciphertext>;

  /**
   * Decrypt a message using existing session
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param ciphertext - Message to decrypt
   * @param receiveWork - When set, the decrypt commits the receive record
   *   that it builds in the same transaction as the session state
   */
  decrypt(
    remoteAddress: ProtocolAddress,
    ciphertext: Ciphertext,
    receiveWork?: ReceiveWorkSeed
  ): Promise<string>;

  /**
   * Get the session record for a remote address.
   *
   * Used by SESAME to sync sessions after PreKeyMessage decryption.
   * Per SESAME specification, after the responder decrypts a PreKeyMessage,
   * the session must sync from KeyStorage to DeviceRecord.
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @returns The session record, or null if no session exists
   */
  getSession(remoteAddress: ProtocolAddress): Promise<SessionRecord | null>;

  /**
   * Rotate EC signed prekey (on the configured refresh interval, 2 days by default)
   */
  rotateEcSignedPreKey(userId: string): Promise<void>;

  /**
   * Rotate Kyber prekey (post-quantum security, same interval as the signed prekey)
   */
  rotateKyberPreKey(userId: string): Promise<void>;

  /**
   * Clean up expired message keys for a session
   *
   * Signal Protocol Section 8.4 recommends deleting message keys older than
   * one week to avoid excessive storage. This method explicitly triggers cleanup.
   *
   * Note: Cleanup also happens automatically during encrypt/decrypt operations.
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   */
  cleanupExpiredKeys(remoteAddress: ProtocolAddress): Promise<void>;

  /**
   * Get identity public key
   */
  getIdentityPublicKey(): Promise<PublicKey>;
}
