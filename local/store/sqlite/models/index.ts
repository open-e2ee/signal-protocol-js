/**
 * Signal Protocol Models
 *
 * Exports the query, factory, and domain-model operations used by the SQLite
 * key storage. Every query takes the executor as its first argument.
 */

// ============================================================================
// Session model
// ============================================================================
export {
  Session,
  // Query functions
  getSessionById,
  getSessionsByIds,
  getSessionIdsByUserId,
  getSessionRecordsByIds,
  getSessionRecordsByUserId,
  getAllSessionIds,
  sessionUserId,
  sessionExists,
  countSessions,
  deleteSessionById,
  deleteAllSessions,
  // Factory functions
  createSession,
  createSessionFromRecord,
  deserializeSessionRecord,
  serializeSessionRecord,
} from './session';

// ============================================================================
// SESAME User Record Model
// ============================================================================
export {
  getSesameUserRecord,
  saveSesameUserRecord,
  getSesameUserIds,
  saveSesameDevice,
  deleteSesameDevice,
  clearSesameState,
} from './sesame-user-record';

// ============================================================================
// Local Identity Model
// ============================================================================
export {
  LocalIdentity,
  getPrimaryIdentityKey,
  primaryIdentityKeyExists,
  countLocalIdentityKeys,
  deletePrimaryIdentityKey,
  deleteAllLocalIdentityKeys,
  getLocalRegistrationId,
  setLocalRegistrationId,
  createPrimaryIdentityKey,
} from './local-identity';

// ============================================================================
// Recipient Identity Model
// ============================================================================
export { buildContactIdentityId } from './identity-key-id';

export {
  RecipientIdentity,
  getContactIdentity,
  getAllContactIdentities,
  countRecipientIdentities,
  deleteContactIdentity,
  deleteAllContactIdentities,
  saveContactIdentity,
  createContactIdentity,
} from './recipient-identity';

// ============================================================================
// EC Signed Prekey Model
// ============================================================================
export {
  EcSignedPreKey,
  // Query functions
  getEcSignedPreKeyByKeyId,
  getCurrentEcSignedPreKey,
  getAllEcSignedPreKeys,
  countEcSignedPreKeys,
  deleteEcSignedPreKeyByKeyId,
  deleteAllEcSignedPreKeys,
  getMaxEcSignedPreKeyId,
  deleteExpiredEcSignedPreKeys,
  storeReplacingEcSignedPreKey,
  cullReplacedEcSignedPreKeys,
  // Factory functions
  createEcSignedPreKey,
} from './ec-signed-prekey';

// ============================================================================
// EC One-Time Prekey Model
// ============================================================================
export {
  EcOneTimePreKey,
  // Query functions
  getEcOneTimePreKeyByKeyId,
  getAllEcOneTimePreKeys,
  countEcOneTimePreKeys,
  deleteEcOneTimePreKeyByKeyId,
  deleteEcOneTimePreKeysByKeyIds,
  deleteAllEcOneTimePreKeys,
  storeBatchEcOneTimePreKeys,
  markAllEcOneTimePreKeysReplaced,
  cullReplacedEcOneTimePreKeys,
  // Factory functions
  createEcOneTimePreKey,
} from './ec-one-time-prekey';

// ============================================================================
// Kyber Prekey Model
// ============================================================================
export {
  KyberPreKey,
  // Query functions
  getKyberPreKeyByKeyId,
  getCurrentKyberPreKey,
  getAllKyberPreKeys,
  countKyberPreKeys,
  deleteKyberPreKeyByKeyId,
  deleteAllKyberPreKeys,
  getMaxKyberPreKeyId,
  cullReplacedKyberPreKeys,
  // Factory functions
  createKyberPreKey,
} from './kyber-prekey';

// ============================================================================
// Kyber One-Time Prekey Model
// ============================================================================
export {
  KyberOneTimePreKey,
  // Query functions
  getKyberOneTimePreKeyByKeyId,
  getAllKyberOneTimePreKeys,
  countKyberOneTimePreKeys,
  deleteKyberOneTimePreKeyByKeyId,
  deleteKyberOneTimePreKeysByKeyIds,
  deleteAllKyberOneTimePreKeys,
  storeBatchKyberOneTimePreKeys,
  markAllKyberOneTimePreKeysReplaced,
  cullReplacedKyberOneTimePreKeys,
  // Factory functions
  createKyberOneTimePreKey,
} from './kyber-one-time-prekey';

// ============================================================================
// Kyber Prekey Used Model (PQXDH replay detection)
// ============================================================================
export {
  ReusedBaseKeyError,
  markKyberPreKeyUsed,
  deleteAllKyberPreKeyUsed,
} from './kyber-prekey-used';

// ============================================================================
// Sender Key Model
// ============================================================================
export {
  SenderKey,
  type StoredSenderKey,
  parseSenderKeyRecord,
  // Query functions
  getSenderKey,
  findGroupBySenderKeyId,
  getSenderKeysByGroup,
  getSenderKeysBySender,
  countSenderKeys,
  countSenderKeysByGroup,
  deleteSenderKey,
  deleteSenderKeysByGroup,
  deleteSenderKeysBySender,
  deleteAllSenderKeys,
  // Factory functions
  createSenderKey,
} from './sender-key';

// ============================================================================
// Message Record Model
// Retry records are indexed by the client timestamp assigned before encryption.
// ============================================================================
export {
  MessageRecord,
  type StoredMessageRecord,
  // Query functions (timestamp-based)
  getMessageRecord,
  deleteMessageRecord,
  // Common query functions
  countMessageRecords,
  deleteExpiredMessageRecords,
  deleteAllMessageRecords,
  deleteMessageRecordsBySessionId,
  getAllMessageRecords,
  updateMessageRecordPlaintext,
  // Factory functions
  createMessageRecord,
} from './message-record';

// ============================================================================
// Skipped Sender Keys (out-of-order group messages)
// ============================================================================
export {
  type SkippedSenderMessageKey,
  storeSkippedSenderKey,
  getSkippedSenderKey,
  deleteSkippedSenderKey,
  countSkippedSenderKeys,
  deleteOldestSkippedSenderKeys,
} from './skipped-sender-key';

// ============================================================================
// Send Log (resendable group content)
// ============================================================================
export {
  insertSendLogPayload,
  getSendLogPayload,
  insertSendLogRecipients,
  setSendLogComplete,
  deleteFinishedSendLogPayload,
  deleteSendLogPayload,
  getSendLogEntry,
  findSendLogEntries,
  getSendLogRecipients,
  findSendLogMessageIds,
  deleteSendLogRecipient,
  incrementSendLogResendCount,
  deleteSendLogBefore,
  deleteAllSendLog,
  saveSendLogResendJob,
  getSendLogResendJob,
  getPendingSendLogResendJobs,
  setSendLogResendJobState,
} from './send-log';
