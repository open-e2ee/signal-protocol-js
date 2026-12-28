/**
 * Reliability ledgers barrel.
 *
 * Domain implementations live under `./reliability/`:
 * - `ledger.ts`: day-bucketed metadata keys, TTLs, and CAS indexing
 * - `outbox-types.ts` & `outbox.ts`: exact-ciphertext outgoing message intents
 * - `timestamps.ts`: sent-timestamp reservations & received-timestamp dedup
 * - `delivery.ts`: outgoing delivery status
 * - `incoming.ts`: processed envelopes & atomic receive completion
 * - `retry.ts`: retry-request, retry-family, and retry-resend ledgers
 */

export {
  OUTGOING_POSTING_WINDOW_MS,
  RELIABILITY_RECORD_TTL_MS,
  RETRY_REQUEST_DEADLINE_MS,
  RETRY_REQUEST_POSTING_WINDOW_MS,
  RETRY_REQUESTER_RECORD_TTL_MS,
} from './reliability/ledger';

export {
  getOutgoingMessageIntent,
  isOpenManualResend,
  manualResendMessageId,
  outgoingDestinationProgressKey,
  outgoingIntentRetainedFrom,
  outgoingManualResends,
  outgoingMessageDeadlineAt,
  outgoingMessageIntentResult,
  withOutgoingMessageIntentLock,
  type OutgoingGroupDevice,
  type OutgoingIntentEndReport,
  type StoredDestinationProgress,
  type StoredDeviceSetUnresolved,
  type StoredGroupSharedMessage,
  type StoredManualResend,
  type StoredManualResendMessage,
  type StoredOutgoingDeviceMessage,
  type StoredOutgoingMessageIntent,
} from './reliability/outbox-types';

export {
  addOutgoingManualResend,
  completeOutgoingMessageIntent,
  completeOutgoingSyncPhase,
  confirmOutgoingPreMessages,
  endOutgoingManualResend,
  endOutgoingMessageIntent,
  listOpenOutgoingIntents,
  markOutgoingDeviceSetUnresolved,
  markOutgoingIntentReported,
  migrateOutgoingIntentRecords,
  reconcileOutgoingDirectDeviceMessages,
  reconcileOutgoingGroupDeviceSet,
  reconcileOutgoingSyncMessages,
  recordOutgoingDestinationProgress,
  recordOutgoingManualResendProgress,
  repairOutgoingDeviceSet,
  replaceOutgoingDirectDeviceMessage,
  replaceOutgoingGroupPreMessages,
  storeOutgoingMessageIntent,
  type OutgoingDestinationProgressUpdate,
  type OutgoingDeviceSetRepair,
  type OutgoingGroupDeviceSetChange,
} from './reliability/outbox';

export {
  getSentClientMessageIds,
  hasReceivedTimestamp,
  migrateReceivedTimestampRecords,
  recordReceivedTimestamp,
  releaseSendTimestamp,
  reserveSendTimestamp,
  type ReceivedMessageKey,
  type SendTimestampRequest,
  type SendTimestampReservation,
} from './reliability/timestamps';

export {
  reportedDeliverySource,
  updateDeliveryStatus,
  type ReportedDeliverySource,
  type StoredDeliverySource,
  type StoredDeliveryStatus,
  type StoredDeviceDelivery,
  type WrittenDeliverySource,
} from './reliability/delivery';

export {
  completeReceiveRecord,
  getProcessedEnvelope,
  hasProcessedEnvelope,
  storeProcessedEnvelope,
  withProcessedEnvelopeLock,
  writeProcessedEnvelopes,
  type ProcessedEnvelope,
  type ProcessedEnvelopeOutcome,
  type ProcessedEnvelopeWrite,
  type ReceiveCompletionWrite,
  type ReceivedTimestampWrite,
} from './reliability/incoming';

export {
  deadlineTerminalClass,
  getRetryFamily,
  getRetryRequest,
  getRetryResend,
  isRetryId,
  listRetryRequestIds,
  markRetryRequestAnswered,
  migrateRetryRequestRecords,
  resolveRetryFamilyMember,
  RETRY_TERMINAL_NULL_MESSAGE_INTERVAL_MS,
  retryAttemptClientMessageId,
  retryFamilyMember,
  retryNullMessageClientMessageId,
  retryRequestAttempt,
  retryRequestClientMessageId,
  retryRequestPostingDeadlineAt,
  retryResendClientMessageId,
  RetryRequestedEnvelopeChangedError,
  storeRetryRequest,
  storeRetryResend,
  updateRetryRequest,
  type ResolvedRetryFamilyMember,
  type RetryFailureClass,
  type RetryFamilyMember,
  type RetryRequestIds,
  type RetryResendTarget,
  type RetryResendTerminal,
  type RetryTerminal,
  type RetryTerminalClass,
  type RetryTerminalNullMessage,
  type RetryTerminalRecovery,
  type StoredRetryRequest,
  type StoredRetryResend,
} from './reliability/retry';
