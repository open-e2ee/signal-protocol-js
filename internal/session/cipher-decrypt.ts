/**
 * Double Ratchet / Triple Ratchet message decryption extracted from SessionCipher.
 */



import type { Ciphertext, IdentityType, PublicKey } from '../../keys';
import { compositeIdentitiesEqual, decodeCompositeIdentityV1 } from '../../keys/identity';

import type { PreKeyMessage, RatchetMessage, SessionState, SessionRecord, Base64 } from '../../types';

import {
  CURRENT_SESSION_RECORD_VERSION,
  SessionRecord as SessionRecordNS,
} from '../../types/session';
import {
  EncryptionError,
  EncryptionErrorCode,
  MessageType,
  DuplicatedMessageError,
  TrustDirection,
} from '../../types';
import { refuseUntrustedIdentity } from './untrusted-identity';

import { ProtocolAddress } from '../../types/address';
import { MESSAGE_FORMAT } from '../../versions';
import * as CryptoUtils from '../crypto';
import { deriveReceivingKey as moduleReceiveKey, storeMessageKeyInChain, DEFAULT_RATCHET_CONFIG } from '../protocol/double-ratchet';

import { asBase64 } from '../../types/utils';
// Black-box SPQR API
// DH ratchet is purely classical. ALL PQ work happens inside spqrSend/spqrRecv
import { spqrRecv } from '../protocol/spqr';


import type { ReceiveWorkSeed } from '../../types/api';
import { performDHRatchetStep, storeSkippedMessageKeys, cleanupExpiredMessageKeys } from './ratchet';

import {
  trySkippedMessageKeys,
  decryptWithKey,
  performReplayRejectionWork,
  createProtobufMacContext,
  type ProtobufMacContext,
} from './decryption';
import {
  validateSessionKeyOwnership,
  validateSessionStateIntegrity,
  getMaxSkipForSession,
} from './validation';
import { sessionLockKey } from './record-locks';

import { type DeferredOwnCommit } from './session-trust';

import { isSessionWiped, wipeEpoch } from './wipe-epoch';
import { SessionResolver } from './session-resolver';
import type { DoubleRatchetState } from '../protocol/double-ratchet';
import { decodeSignalProtocolMessage, decodePreKeySignalProtocolMessage, parseSignalProtocolMessageEnvelope, parsePreKeySignalProtocolMessageEnvelope } from '../encoding/proto';


import type { SessionCipherContext } from "./cipher-encrypt";

function identityTypeFromWire(value: number): IdentityType {
  if (value === 1) return 'aci';
  if (value === 2) return 'pni';
  throw new Error('Recipient identity type must be ACI=1 or PNI=2');
}

/**
 * Clone session state for a single decrypt attempt.
 *
 * Decryption operates on a clone and persists it only after authentication and
 * plaintext recovery succeed.
 */

function cloneSessionStateForDecryptAttempt(session: SessionState): SessionState {
  return CryptoUtils.cloneProtocolState(session);
}

interface MatchingPreKeySession {
  session: SessionState;
  archivedBaseKey: Base64 | null;
}

/**
 * If a retried PreKeyMessage references an existing base key, decrypt with the
 * matching session. Re-running PQXDH could require one-time prekeys that
 * the first attempt already consumed.
 */
function findMatchingPreKeySession(
  record: SessionRecord | null,
  prekeyMessage: PreKeyMessage
): MatchingPreKeySession | null {
  if (!record) {
    return null;
  }

  const baseKey = prekeyMessage.senderEphemeralKey as Base64;
  const matchingSession = SessionRecordNS.findSession(record, baseKey);
  if (
    !matchingSession ||
    !compositeIdentitiesEqual(matchingSession.remoteIdentity, prekeyMessage.senderIdentity)
  ) {
    return null;
  }

  return {
    session: matchingSession,
    archivedBaseKey: record.currentSession?.baseKey === baseKey ? null : baseKey,
  };
}


export async function decryptSessionMessage(ctx: SessionCipherContext, 
    remoteAddress: ProtocolAddress,
    ciphertext: Ciphertext,
    receiveWork?: ReceiveWorkSeed
  ): Promise<string> {
    let deferred = null as DeferredOwnCommit | null;
    // For a deferred PreKey commit: true when a session of the device held
    // the base key before this decrypt, as the context of a refused Kyber
    // prekey use tells.
    let deferredBaseKeySessionExists: boolean | undefined;
    // The log of the stored session, for a deferred commit after it completes.
    let logSaved = null as (() => void) | null;
    const decrypted = await ctx.lock.acquire(sessionLockKey(remoteAddress), async () => {
      try {
        // Parse message FIRST (before loading session)
        // Detect format and parse: protobuf binary (base64) or JSON
        let message: RatchetMessage | PreKeyMessage;
        let protobufMacContext: ProtobufMacContext | undefined;
        let receivedPqRatchetBytes: Uint8Array | undefined;

        // A message that does not decode or parse is malformed, so its
        // failure is INVALID_CIPHERTEXT. No resend repairs it.
        try {
          // Binary protobuf format (base64-encoded)
          const framedBytes = CryptoUtils.base64ToBytes(ciphertext as Base64);

          // Detect message type from first protobuf tag (after version byte):
          // - SignalProtocolMessage field 1 (bytes) -> tag 0x0A
          // - PreKeySignalProtocolMessage field 1 (uint32) -> tag 0x08, or field 2 (bytes) -> tag 0x12
          const firstProtoTag = framedBytes[1];
          const isBinaryPreKey = firstProtoTag === 0x08 || firstProtoTag === 0x12;

          if (isBinaryPreKey) {
            // PreKeySignalProtocolMessage: [version_byte][protobuf] (no MAC)
            const { protobufBytes: outerProtobuf } =
              parsePreKeySignalProtocolMessageEnvelope(framedBytes);
            const preKeyFields = decodePreKeySignalProtocolMessage(outerProtobuf);

            // Inner framed SignalProtocolMessage from field 4
            const innerFramed = preKeyFields.message;
            const { protobufBytes: innerProtobuf, mac: innerMac } =
              parseSignalProtocolMessageEnvelope(innerFramed);
            const signalFields = decodeSignalProtocolMessage(innerProtobuf);

            // The outer field selects the local key namespace before MAC
            // verification. Requiring an identical value inside the MACed
            // SignalProtocolMessage prevents an attacker from switching that choice.
            if (signalFields.recipientIdentityType !== preKeyFields.recipientIdentityType) {
              throw new EncryptionError(
                'PreKeySignalProtocolMessage recipient identity namespace is not MAC-bound',
                EncryptionErrorCode.INVALID_CIPHERTEXT
              );
            }
            const recipientIdentityType = identityTypeFromWire(preKeyFields.recipientIdentityType);

            protobufMacContext = createProtobufMacContext(
              innerFramed,
              innerMac,
              signalFields.addresses
            );

            // Keep raw pqRatchet bytes (opaque, decoded by spqrRecv later)
            const pqRatchetRaw = signalFields.pqRatchet;

            // Convert protobuf fields back to PreKeyMessage JS object. The
            // ratchetKey strips its 0x05 prefix (33->32 bytes) and converts to
            // a base64 string. The ratchet key is a public header field, so
            // its length check does not depend on secret data.
            const ratchetKeyRaw =
              signalFields.ratchetKey.length === 33
                ? CryptoUtils.deserializePublicKey(signalFields.ratchetKey)
                : signalFields.ratchetKey;
            const baseKeyRaw =
              preKeyFields.baseKey.length === 33
                ? CryptoUtils.deserializePublicKey(preKeyFields.baseKey)
                : preKeyFields.baseKey;
            const senderIdentity = decodeCompositeIdentityV1(preKeyFields.identityKey);

            message = {
              type: MessageType.PREKEY,
              messageVersion: MESSAGE_FORMAT,
              ratchetKey: CryptoUtils.bytesToBase64(ratchetKeyRaw),
              counter: signalFields.counter,
              previousCounter: signalFields.previousCounter,
              ciphertext: CryptoUtils.bytesToBase64(signalFields.ciphertext),
              mac: CryptoUtils.bytesToBase64(innerMac), // Store envelope MAC for reference
              senderId: remoteAddress.userId,
              senderDeviceId: remoteAddress.deviceId,
              senderIdentity,
              senderEphemeralKey: CryptoUtils.bytesToBase64(baseKeyRaw),
              senderRegistrationId: preKeyFields.registrationId,
              recipientIdentityType,
              usedSignedPreKeyId: preKeyFields.ecSignedPreKeyId,
              usedOneTimePreKeyId: preKeyFields.ecOneTimePreKeyId,
              usedKyberPreKeyId: preKeyFields.kemLastResortPreKeyId,
              kyberCiphertext: preKeyFields.kemLastResortCiphertext?.length
                ? CryptoUtils.bytesToBase64(preKeyFields.kemLastResortCiphertext)
                : undefined,
              usedKemOneTimePreKeyId: preKeyFields.kemOneTimePreKeyId,
              kemOneTimePreKeyCiphertext: preKeyFields.kemOneTimeCiphertext?.length
                ? CryptoUtils.bytesToBase64(preKeyFields.kemOneTimeCiphertext)
                : undefined,
            } as PreKeyMessage;
            // Store raw pqRatchet bytes for opaque processing by spqrRecv
            receivedPqRatchetBytes = pqRatchetRaw;
          } else {
            // SignalProtocolMessage: [version_byte][protobuf][MAC(8)]
            const { protobufBytes, mac: envelopeMac } =
              parseSignalProtocolMessageEnvelope(framedBytes);
            const signalFields = decodeSignalProtocolMessage(protobufBytes);

            protobufMacContext = createProtobufMacContext(
              framedBytes,
              envelopeMac,
              signalFields.addresses
            );

            // Keep raw pqRatchet bytes (opaque, decoded by spqrRecv later)
            const pqRatchetRaw = signalFields.pqRatchet;

            const ratchetKeyRaw =
              signalFields.ratchetKey.length === 33
                ? CryptoUtils.deserializePublicKey(signalFields.ratchetKey)
                : signalFields.ratchetKey;

            message = {
              type: MessageType.RATCHET,
              messageVersion: MESSAGE_FORMAT,
              ratchetKey: CryptoUtils.bytesToBase64(ratchetKeyRaw) as PublicKey,
              counter: signalFields.counter,
              previousCounter: signalFields.previousCounter,
              ciphertext: CryptoUtils.bytesToBase64(signalFields.ciphertext),
              mac: CryptoUtils.bytesToBase64(envelopeMac),
            };
            // Store raw pqRatchet bytes for opaque processing by spqrRecv
            receivedPqRatchetBytes = pqRatchetRaw;
          }
        } catch (error) {
          if (error instanceof EncryptionError) throw error;
          throw new EncryptionError('Malformed message', EncryptionErrorCode.INVALID_CIPHERTEXT, {
            originalError: error as Error,
          });
        }
        const ratchetKeyFromMessage = message.ratchetKey;
        const previousCounterFromMessage = message.previousCounter;
        const counterFromMessage = message.counter;

        // Check if this is a PreKeyMessage (first message from initiator)
        const isPreKeyMessage = message.type === MessageType.PREKEY;

        // A PreKeyMessage can legitimately arrive before a session exists.
        const epoch = wipeEpoch(ctx.keyStorage);
        let existingRecord = await ctx.keyStorage.getSessionRecord(remoteAddress);
        if (existingRecord && existingRecord.version !== CURRENT_SESSION_RECORD_VERSION) {
          await ctx.keyStorage.deleteSessionRecord(remoteAddress);
          existingRecord = null;
        }
        // The decrypt can replace `existingRecord` with an archived record.
        const readSnapshot = ctx.trust.readSnapshot(remoteAddress, existingRecord, epoch);
        let session = existingRecord?.currentSession
          ? cloneSessionStateForDecryptAttempt(existingRecord.currentSession)
          : null;

        // SESAME §3.2 & §3.4: For RatchetMessages, get ALL session candidates (current + archived)
        // This supports decryption of delayed messages using archived sessions.
        // PreKeyMessages either use an existing matching base-key session or establish a new one.
        const sessionCandidates =
          !isPreKeyMessage && existingRecord
            ? SessionResolver.findDecryptingSessions(existingRecord)
            : [];
        // Track which candidate index to try next on failure.
        // If we already have a current session, we have effectively "used"
        // index 0 (the current session). On failure we should therefore start
        // from index 1 (archived sessions).
        let currentCandidateIndex = session ? 1 : 0;
        let usedArchivedCandidate: { baseKey: Base64 } | null = null;

        // If no current session but have archived candidates, try first archived
        // This handles the case where currentSession is null but archived sessions exist
        if (!isPreKeyMessage && !session && sessionCandidates.length > 0) {
          const firstCandidate = sessionCandidates[currentCandidateIndex++];
          session = cloneSessionStateForDecryptAttempt(firstCandidate.session);
          if (!firstCandidate.isActive && firstCandidate.baseKey) {
            usedArchivedCandidate = { baseKey: firstCandidate.baseKey };
          }
          ctx.logger.debug('Using archived session candidate (no current session)', {
            category: 'E2EE',
            data: {
              operation: 'decrypt',
              isActive: firstCandidate.isActive,
              candidateIndex: currentCandidateIndex - 1,
              totalCandidates: sessionCandidates.length,
            },
          });
        }

        // DIAGNOSTIC: Log session state on load to detect key corruption
        if (session) {
          ctx.logger.breadcrumb('decrypt: Loaded existing session', {
            category: 'E2EE',
            level: 'debug',
            data: {
              operation: 'session-load',
              isInitiator: session.isInitiator,
              DHsPublicKey: session.DHs?.publicKey?.substring(0, 20) ?? 'undefined',
              DHr: session.DHr?.substring(0, 20) ?? 'undefined',
              hasCKs: !!session.CKs,
              hasCKr: !!session.CKr,
              remoteAddress: ProtocolAddress.toString(remoteAddress),
            },
          });
        }

        let retriedAfterArchive = false;
        let preKeyMatchedExistingSession = false;
        const prekeyMessage = isPreKeyMessage ? (message as PreKeyMessage) : null;
        let prekeyRemoteProtocolAddress: ProtocolAddress | null = null;

        if (prekeyMessage) {
          if (prekeyMessage.senderDeviceId === undefined) {
            throw new EncryptionError(
              'PreKeyMessage missing senderDeviceId - multi-device protocol requires explicit device ID',
              EncryptionErrorCode.INVALID_CIPHERTEXT
            );
          }
          prekeyRemoteProtocolAddress = ProtocolAddress.create(
            prekeyMessage.senderId,
            prekeyMessage.senderDeviceId
          );

          // SECURITY: Validate sender matches expected address for every PreKeyMessage.
          // This prevents session hijacking even when a current session already exists.
          if (!ProtocolAddress.equals(prekeyRemoteProtocolAddress, remoteAddress)) {
            throw new EncryptionError(
              `Sender identity mismatch: message from ${ProtocolAddress.toString(prekeyRemoteProtocolAddress)} ` +
                `but expected ${ProtocolAddress.toString(remoteAddress)}. ` +
                'This may indicate a session hijacking attempt.',
              EncryptionErrorCode.IDENTITY_MISMATCH
            );
          }
        }

        // CRITICAL: Check for identity key change when receiving
        // PreKeyMessage with an existing session.
        //
        // This handles the device reset scenario. The sender has reinstalled
        // their app and generated a new identity key, but we have an old
        // session that cannot decrypt.
        if (session && prekeyMessage) {
          const storedIdentity = session.remoteIdentity;
          const incomingIdentity = prekeyMessage.senderIdentity;

          // Compare identity keys (both are base64 PublicKey strings)
          if (!compositeIdentitiesEqual(storedIdentity, incomingIdentity)) {
            // Sender matches expected address - this is a legitimate identity key change (device reset)
            ctx.logger.warn('Identity key changed detected - sender may have reinstalled', {
              category: 'SECURITY',
              data: {
                remoteAddress: ProtocolAddress.toString(remoteAddress),
                event: 'identity_key_changed',
              },
            });

            // Discard old session and old-identity archives (different identity key)
            session = null;
            existingRecord = null;

            ctx.logger.info('Old session discarded, establishing new session from PreKeyMessage', {
              category: 'E2EE',
              data: { remoteAddress: ProtocolAddress.toString(remoteAddress) },
            });
          }
        }

        if (prekeyMessage) {
          const isTrustedPreKeyIdentity = await ctx.trust.isTrusted(
            remoteAddress,
            prekeyMessage.senderIdentity,
            TrustDirection.RECEIVING,
            'aci'
          );
          if (!isTrustedPreKeyIdentity) {
            throw refuseUntrustedIdentity(ctx.onUntrustedIdentity, {
              address: remoteAddress,
              identity: prekeyMessage.senderIdentity,
              identityType: 'aci',
              direction: TrustDirection.RECEIVING,
            });
          }

          const matchingPreKeySession = findMatchingPreKeySession(existingRecord, prekeyMessage);
          if (matchingPreKeySession) {
            session = cloneSessionStateForDecryptAttempt(matchingPreKeySession.session);
            preKeyMatchedExistingSession = true;
            usedArchivedCandidate = matchingPreKeySession.archivedBaseKey
              ? { baseKey: matchingPreKeySession.archivedBaseKey }
              : null;
            ctx.logger.debug(
              'PreKeyMessage matched existing base-key session; skipping X3DH/PQXDH establishment',
              {
                category: 'E2EE',
                data: {
                  operation: 'prekey-existing-session',
                  archived: matchingPreKeySession.archivedBaseKey !== null,
                  remoteAddress: ProtocolAddress.toString(remoteAddress),
                },
              }
            );
          }
        }

        // Track for auto-recovery: if PreKeyMessage decryption fails on an existing session,
        // we archive the corrupted session and retry with fresh establishment.
        const hadExistingSession = session !== null;

        // Auto-recovery retry loop for:
        // 1. PreKeyMessage failures on existing sessions (archive and retry once) - needs max 2 attempts
        // 2. RatchetMessage failures (try all archived session candidates per SESAME §3.2)
        //
        // For RatchetMessages, we only need sessionCandidates.length attempts
        // (or 1 if empty). For PreKeyMessages, we need at least 2 for the
        // archive-and-retry pattern.
        const maxAttempts = isPreKeyMessage ? 2 : Math.max(1, sessionCandidates.length);
        for (let attempt = 0; attempt < maxAttempts; attempt++) {
          try {
            // On retry: archive corrupted session and reset for fresh establishment
            if (retriedAfterArchive) {
              if (existingRecord) {
                // Stage recovery against a deep clone. Persisting (or mutating an
                // adapter-owned object) here would let a message that ultimately
                // fails authentication archive a valid durable session.
                const candidateRecord = CryptoUtils.cloneProtocolState(existingRecord);
                const archivedRecord = SessionRecordNS.archiveCurrentState(candidateRecord);
                existingRecord = archivedRecord;
              }
              session = null;
              retriedAfterArchive = false; // Reset flag after archiving
              ctx.logger.info(
                'Staged corrupted-session archive; retrying PreKeyMessage establishment',
                {
                  category: 'E2EE',
                  data: { remoteAddress: ProtocolAddress.toString(remoteAddress), attempt },
                }
              );
            }

            // If no session exists AND this is a PreKeyMessage, establish session as responder
            if (!session && isPreKeyMessage) {
              ctx.logger.breadcrumb('Received PreKeyMessage - establishing session as responder', {
                category: 'E2EE',
                level: 'info',
                data: { messageType: 'PreKeyMessage', role: 'responder' },
              });

              if (!prekeyMessage || !prekeyRemoteProtocolAddress) {
                throw new EncryptionError(
                  'PreKeyMessage missing establishment metadata',
                  EncryptionErrorCode.INVALID_CIPHERTEXT
                );
              }

              ctx.logger.breadcrumb('Establishing session as responder', {
                category: 'E2EE',
                level: 'info',
                data: {
                  remoteAddress: ProtocolAddress.toString(prekeyRemoteProtocolAddress),
                  role: 'responder',
                },
              });

              // Delegate session establishment to callback (handled by manager)
              session = await ctx.establishSession(prekeyRemoteProtocolAddress, prekeyMessage);

              // Note: Session is stored at line 1053 AFTER successful decryption.
              // Partial or incomplete sessions from failed decrypts therefore never reach storage.

              ctx.logger.breadcrumb('Session established from PreKeyMessage - ready to decrypt', {
                category: 'E2EE',
                level: 'info',
                data: { messageType: 'PreKeyMessage', role: 'responder' },
              });

              // DIAGNOSTIC: Log newly established session keys to detect corruption
              ctx.logger.breadcrumb('decrypt: Newly established session keys', {
                category: 'E2EE',
                level: 'debug',
                data: {
                  operation: 'session-established',
                  isInitiator: session.isInitiator,
                  DHsPublicKey: session.DHs?.publicKey?.substring(0, 20) ?? 'undefined',
                  DHr: session.DHr?.substring(0, 20) ?? 'undefined',
                  hasCKs: !!session.CKs,
                  hasCKr: !!session.CKr,
                  baseKey: session.baseKey?.substring(0, 20) ?? 'undefined',
                },
              });
            } else if (!session) {
              throw new EncryptionError(
                `No session found for ${ProtocolAddress.toString(remoteAddress)}`,
                EncryptionErrorCode.SESSION_NOT_FOUND
              );
            }

            // Validate session state integrity FIRST (receiverChains, etc.)
            // This catches corruption that would cause runtime errors in subsequent operations
            // MUST run before cleanupExpiredMessageKeys which accesses receiverChains
            validateSessionStateIntegrity(session, ctx.logger);

            // Cleanup expired message keys before decryption (Section 8.4)
            cleanupExpiredMessageKeys(session, undefined, ctx.logger);

            // Validate session key ownership to detect corrupted sessions
            // This catches the "swapped keys" bug where DHr equals our own signed prekey
            const signedPreKey = await ctx.keyStorage.getEcSignedPreKey();
            if (signedPreKey) {
              validateSessionKeyOwnership(session, signedPreKey.publicKey, ctx.logger);
            }

            // Plaintext counters from message (Section 3 variant - no header decryption needed)
            const counters = {
              previousCounter: previousCounterFromMessage,
              counter: counterFromMessage,
            };

            ctx.logger.debug('Processing message with plaintext header', {
              category: 'E2EE',
              data: {
                operation: 'decrypt',
                counter: counters.counter,
                previousCounter: counters.previousCounter,
                ratchetKeyPreview: ratchetKeyFromMessage?.substring(0, 20),
              },
            });

            // Step 1: Try all skipped message keys first (using DHr:N key
            // format). Pass pqRatchetBytes so the skipped key path can decode
            // the SPQR epoch and messageNumber for PQ key combination. That
            // decode does not advance the main SPQR receive chain.
            const skippedPlaintext = await trySkippedMessageKeys(
              session,
              ratchetKeyFromMessage,
              counters.counter,
              message,
              protobufMacContext,
              receivedPqRatchetBytes,
              ctx.logger
            );

            if (skippedPlaintext !== null) {
              const isTrustedReceivingIdentity = await ctx.trust.isTrusted(
                remoteAddress,
                session.remoteIdentity,
                TrustDirection.RECEIVING,
                session.remoteIdentityType
              );
              if (!isTrustedReceivingIdentity) {
                throw refuseUntrustedIdentity(ctx.onUntrustedIdentity, {
                  address: remoteAddress,
                  identity: session.remoteIdentity,
                  identityType: session.remoteIdentityType,
                  direction: TrustDirection.RECEIVING,
                });
              }

              // H3: Mark session as acknowledged and clear unacknowledged PreKey items.
              ctx.markSessionAcknowledged(session);

              // SESAME §3.4: an archived session that decrypted with a skipped
              // key becomes the active session, as on the normal decrypt path.
              // The displaced current session goes to the archive.
              let recordToStore: SessionRecord;
              if (usedArchivedCandidate && existingRecord) {
                const promotedRecord = SessionResolver.promoteSession(
                  existingRecord,
                  usedArchivedCandidate.baseKey
                );
                if (promotedRecord) {
                  promotedRecord.currentSession = session;
                  recordToStore = promotedRecord;
                } else {
                  recordToStore = { ...existingRecord, currentSession: session };
                  ctx.logger.warn('SESAME: Failed to promote archived session, using as-is', {
                    category: 'E2EE',
                    data: { baseKey: usedArchivedCandidate.baseKey.substring(0, 20) + '...' },
                  });
                }
              } else {
                // Preserve archivedSessions when storing after skipped key decryption
                recordToStore = existingRecord
                  ? { ...existingRecord, currentSession: session }
                  : ctx.wrapSession(session);
              }
              const pendingDeletion = session.pendingPreKeyDeletion;
              if (isPreKeyMessage) {
                delete session.pendingPreKeyDeletion;
                deferredBaseKeySessionExists = preKeyMatchedExistingSession;
                deferred = await ctx.trust.commit(
                  {
                    address: remoteAddress,
                    record: recordToStore,
                    receiveWork: receiveWork?.({ plaintext: skippedPlaintext }),
                    contactIdentity: session.remoteIdentity,
                    contactIdentityType: session.remoteIdentityType,
                    localIdentityType: pendingDeletion?.identityType ?? session.localIdentityType,
                    oneTimePreKeyId: pendingDeletion?.oneTimePreKeyId,
                    kemOneTimePreKeyId: pendingDeletion?.kemOneTimePreKeyId,
                    kyberPreKeyUse: pendingDeletion?.kyberPreKeyUse
                      ? {
                          ...pendingDeletion.kyberPreKeyUse,
                          baseKeyBytes: Uint8Array.from(
                            pendingDeletion.kyberPreKeyUse.baseKeyBytes
                          ),
                        }
                      : undefined,
                    // A PreKey session can come from a new install of the device,
                    // which holds no own sender key. The same commit deletes the
                    // handoff rows of the device in every group, as the PreKey decrypt
                    // of one Signal client does in a separate write.
                    senderKeyHandoffInvalidation: {
                      userId: remoteAddress.userId,
                      deviceId: remoteAddress.deviceId,
                    },
                  }, readSnapshot, existingRecord ?? undefined);
              } else {
                deferred = await ctx.trust.commit({
                  address: remoteAddress, record: recordToStore, receiveWork: receiveWork?.({ plaintext: skippedPlaintext }),
                  contactIdentity: session.remoteIdentity, contactIdentityType: session.remoteIdentityType, localIdentityType: session.localIdentityType,
                }, readSnapshot, existingRecord ?? undefined);
              }
              return skippedPlaintext;
            }

            // Step 2: Check if DH ratchet is needed
            // Per Signal Protocol Section 3.3 - DH ratchet is triggered when:
            // - DHr is undefined (lazy initialization - responder's first message)
            // - DHr differs from message's ratchet key (sender ratcheted)
            // String equality is fine here. DHr is transmitted in plaintext message
            // headers and is not secret.
            //
            const isLazyInit = session.DHr === undefined;
            const dhChanged = !isLazyInit && ratchetKeyFromMessage !== session.DHr;

            // SECURITY: Check if this is a replay from an old chain.
            // If ratchetKey is in processedChains but NOT in receiverChains,
            // it is a replay attack. The message was already processed, or
            // all keys from that chain were consumed.
            if (dhChanged) {
              // Initialize processedChains if not present
              if (!session.processedChains) {
                session.processedChains = {};
              }

              // Check if this ratchet key was from a previous chain that we have already processed
              const previousChainInfo = session.processedChains[ratchetKeyFromMessage];
              if (previousChainInfo) {
                // This is an old chain - if not in receiverChains, it is a replay
                // (trySkippedMessageKeys already checked receiverChains and returned null)
                ctx.logger.warn('Replay attack detected: message from processed chain', {
                  category: 'E2EE',
                  data: {
                    operation: 'replay-detected-old-chain',
                    counter: counters.counter,
                    ratchetKeyPreview: ratchetKeyFromMessage?.substring(0, 20),
                    lastNrOnChain: previousChainInfo.lastNr,
                  },
                });

                // Reduce gross replay-vs-decrypt path differences without a
                // JavaScript constant-time or timing-equivalence claim.
                await performReplayRejectionWork();

                throw new EncryptionError(
                  `Message replay detected: ratchet key from processed chain (message ${counters.counter} on chain processed up to Nr=${previousChainInfo.lastNr})`,
                  EncryptionErrorCode.MESSAGE_DUPLICATE,
                  { counter: counters.counter }
                );
              }
            }

            const needsDHRatchet = isLazyInit || dhChanged;

            if (needsDHRatchet) {
              ctx.logger.debug('DH ratchet needed', {
                category: 'E2EE',
                data: {
                  operation: 'decrypt',
                  isLazyInit,
                  dhChanged,
                  ratchetKeyPreview: ratchetKeyFromMessage?.substring(0, 20),
                  sessionDHrPreview: session.DHr?.substring(0, 20),
                },
              });

              // Step 3: Skip keys from old receiving chain before DH ratchet
              // (only if not lazy init - Bob's first message has no old chain)
              if (!isLazyInit && counters.previousCounter > 0 && session.CKr && session.DHr) {
                const oldDHr = session.DHr;
                const oldNr = session.Nr;
                let currentChainKey = CryptoUtils.base64ToBytes(session.CKr);

                // DoS protection: previousCounter is an unauthenticated header field, and
                // the message key that would authenticate this sender is only derived by
                // the loop below. Bound the catch-up the same way the current-chain path
                // is bounded in storeSkippedMessageKeys, before deriving anything.
                const maxOldChainSkip = getMaxSkipForSession(session, ctx.maxSkip);
                if (oldNr + maxOldChainSkip < counters.previousCounter) {
                  throw new Error(
                    `Too many skipped messages (gap of ${counters.previousCounter - oldNr} exceeds limit of ${maxOldChainSkip})`
                  );
                }

                ctx.logger.debug('Skipping keys from old receiving chain before DH ratchet', {
                  category: 'E2EE',
                  data: { operation: 'decrypt', previousCounter: counters.previousCounter, oldNr },
                });

                // Initialize receiverChains if not present
                if (!session.receiverChains) {
                  session.receiverChains = [];
                }

                for (let i = oldNr; i < counters.previousCounter; i++) {
                  const { chainKey: newChainKey, messageKey } =
                    CryptoUtils.kdfChainKey(currentChainKey);

                  // Store skipped key in receiverChains structure (v3 protobuf-compatible)
                  storeMessageKeyInChain(
                    session as DoubleRatchetState,
                    asBase64(oldDHr),
                    i,
                    messageKey,
                    undefined,
                    ctx.logger
                  );

                  CryptoUtils.secureZeroBytes(messageKey);
                  CryptoUtils.secureZeroBytes(currentChainKey);
                  currentChainKey = newChainKey;
                }

                CryptoUtils.secureZeroBytes(currentChainKey);

                // Store this chain as processed for replay detection
                // Initialize processedChains if not present
                if (!session.processedChains) {
                  session.processedChains = {};
                }
                session.processedChains[oldDHr] = {
                  lastNr: counters.previousCounter,
                  timestamp: Date.now(),
                };

                ctx.logger.debug('Stored processed chain for replay detection', {
                  category: 'E2EE',
                  data: {
                    operation: 'store-processed-chain',
                    oldDHrPreview: oldDHr.substring(0, 20),
                    lastNr: counters.previousCounter,
                  },
                });
              }

              // Step 4: perform the classical DH ratchet without touching SPQR.
              await performDHRatchetStep(session, ratchetKeyFromMessage, ctx.logger);

              ctx.logger.debug('DH ratchet completed', {
                category: 'E2EE',
                data: { operation: 'decrypt', newDHr: ratchetKeyFromMessage?.substring(0, 20) },
              });
            }

            // Self-sessions use the larger Note-to-Self skip limit.
            const maxSkippedMessages = getMaxSkipForSession(session, ctx.maxSkip);
            await storeSkippedMessageKeys(
              session,
              counters.counter,
              { ...DEFAULT_RATCHET_CONFIG, maxSkippedMessages },
              ctx.logger
            );

            // Process SPQR after the DH ratchet. The SPQR boundary owns:
            // version negotiation, kyber key storage, decapsulation, epoch advancement, key derivation
            let spqrRecvResult: { messageKey: Uint8Array | null } | undefined;
            if (session.tripleRatchet?.enabled && session.tripleRatchet.spqrState) {
              spqrRecvResult = await spqrRecv(
                session.tripleRatchet.spqrState,
                receivedPqRatchetBytes,
                ctx.logger,
                ctx.protocolStrategy
              );
            }

            // Step 7: Derive message key using ratchet (Triple or Double)
            // Session was validated earlier (via storeSkippedMessageKeys) - pass directly
            let finalMessageKey: Uint8Array;
            let pqMessageKeySalt: Uint8Array | undefined;

            if (spqrRecvResult?.messageKey) {
              // Triple Ratchet: profile message key derivation (Section 6)
              ctx.logger.debug('Triple Ratchet: Deriving combined EC + PQ message key', {
                category: 'E2EE',
                data: { operation: 'triple-ratchet-decrypt', counter: counters.counter },
              });

              // Step A: EC message key from Double Ratchet
              const ecResult = await moduleReceiveKey(session as DoubleRatchetState, ctx.logger);

              // Step B: Expand with EC input key + PQ optional salt
              finalMessageKey = ecResult.messageKey;
              pqMessageKeySalt = spqrRecvResult.messageKey;

              ctx.logger.breadcrumb('Triple Ratchet: Combined EC + PQ message keys', {
                category: 'E2EE',
                level: 'debug',
                data: { operation: 'triple-ratchet-decrypt', ecMessageNumber: session.Nr - 1 },
              });
            } else {
              ctx.logger.debug('Double Ratchet: Deriving EC message key', {
                category: 'E2EE',
                data: { operation: 'decrypt', counter: counters.counter },
              });

              // Pass session directly - mutations happen in place
              const doubleResult = await moduleReceiveKey(
                session as DoubleRatchetState,
                ctx.logger
              );
              finalMessageKey = doubleResult.messageKey;
            }

            // No applyRatchetState needed - mutations happened directly on session

            // Step 7: Decrypt message with MAC verification
            let plaintext: string;
            try {
              plaintext = await decryptWithKey(
                finalMessageKey,
                message as RatchetMessage,
                session,
                protobufMacContext,
                pqMessageKeySalt,
                ctx.logger
              );
            } finally {
              // Best-effort overwrite owned message-key bytes after use.
              CryptoUtils.secureZeroBytes(finalMessageKey);
              if (pqMessageKeySalt) {
                CryptoUtils.secureZeroBytes(pqMessageKeySalt);
                pqMessageKeySalt = undefined;
              }
            }

            session.lastUsedAt = Date.now();

            // H2: Authenticate before checking receiving trust. PreKey identity
            // persistence is deferred into the atomic responder commit below.
            const isTrustedReceivingIdentity = await ctx.trust.isTrusted(
              remoteAddress,
              session.remoteIdentity,
              TrustDirection.RECEIVING,
              session.remoteIdentityType
            );
            if (!isTrustedReceivingIdentity) {
              throw refuseUntrustedIdentity(ctx.onUntrustedIdentity, {
                address: remoteAddress,
                identity: session.remoteIdentity,
                identityType: session.remoteIdentityType,
                direction: TrustDirection.RECEIVING,
              });
            }

            // SESAME §3.4: Session Convergence - promote archived session to active if used
            // Both parties then converge to the same session for future messages
            let recordToStore: SessionRecord;
            if (usedArchivedCandidate && existingRecord) {
              const promotedRecord = SessionResolver.promoteSession(
                existingRecord,
                usedArchivedCandidate.baseKey
              );
              if (promotedRecord) {
                // Update the promoted session with latest state
                promotedRecord.currentSession = session;
                recordToStore = promotedRecord;
                ctx.logger.info(
                  'SESAME: Promoted archived session after successful decrypt (convergence)',
                  {
                    category: 'E2EE',
                    data: {
                      operation: 'session-convergence',
                      baseKey: usedArchivedCandidate.baseKey.substring(0, 20) + '...',
                    },
                  }
                );
              } else {
                // Fallback if promotion fails (should not happen)
                recordToStore = { ...existingRecord, currentSession: session };
                ctx.logger.warn('SESAME: Failed to promote archived session, using as-is', {
                  category: 'E2EE',
                  data: { baseKey: usedArchivedCandidate.baseKey.substring(0, 20) + '...' },
                });
              }
            } else {
              // Use existingRecord if available to preserve archivedSessions (from auto-recovery)
              // Otherwise create fresh wrapper for new sessions
              recordToStore = existingRecord
                ? { ...existingRecord, currentSession: session }
                : ctx.wrapSession(session);
            }

            // H3: Mark session as acknowledged and clear unacknowledged PreKey items.
            // This prevents unacknowledged session timeout from blocking future sends.
            ctx.markSessionAcknowledged(session);

            const pendingDeletion = session.pendingPreKeyDeletion;
            if (isPreKeyMessage) {
              delete session.pendingPreKeyDeletion;
              deferredBaseKeySessionExists = preKeyMatchedExistingSession;
              deferred = await ctx.trust.commit(
                {
                  address: remoteAddress,
                  record: recordToStore,
                  receiveWork: receiveWork?.({ plaintext }),
                  contactIdentity: session.remoteIdentity,
                  contactIdentityType: session.remoteIdentityType,
                  localIdentityType: pendingDeletion?.identityType ?? session.localIdentityType,
                  oneTimePreKeyId: pendingDeletion?.oneTimePreKeyId,
                  kemOneTimePreKeyId: pendingDeletion?.kemOneTimePreKeyId,
                  kyberPreKeyUse: pendingDeletion?.kyberPreKeyUse
                    ? {
                        ...pendingDeletion.kyberPreKeyUse,
                        baseKeyBytes: Uint8Array.from(pendingDeletion.kyberPreKeyUse.baseKeyBytes),
                      }
                    : undefined,
                  // A PreKey session can come from a new install of the device,
                  // which holds no own sender key. The same commit deletes the
                  // handoff rows of the device in every group, as the PreKey decrypt
                  // of one Signal client does in a separate write.
                  senderKeyHandoffInvalidation: {
                    userId: remoteAddress.userId,
                    deviceId: remoteAddress.deviceId,
                  },
                }, readSnapshot, existingRecord ?? undefined);
            } else {
              deferred = await ctx.trust.commit({
                address: remoteAddress, record: recordToStore, receiveWork: receiveWork?.({ plaintext }),
                contactIdentity: session.remoteIdentity, contactIdentityType: session.remoteIdentityType, localIdentityType: session.localIdentityType,
              }, readSnapshot, existingRecord ?? undefined);
            }

            const { Nr } = session;
            logSaved = () =>
              ctx.logger.debug('Session saved after message decryption', {
                category: 'E2EE',
                data: { operation: 'decrypt', Nr },
              });
            if (deferred === null) logSaved();

            return plaintext;
          } catch (innerError) {
            // The store refused the Kyber prekey use of this PreKey message
            // at the session commit. A new session from the same message
            // meets the same refusal, so no archive and retry runs. The
            // context tells whether a session of this device held the base
            // key before this decrypt. `isPartialCommitKyberPreKeyUse`
            // classifies the failure.
            if (
              isPreKeyMessage &&
              innerError instanceof Error &&
              innerError.name === 'ReusedBaseKeyError'
            ) {
              throw new EncryptionError(
                'Failed to decrypt message',
                EncryptionErrorCode.DECRYPTION_FAILED,
                {
                  originalError: innerError,
                  baseKeySessionExists: preKeyMatchedExistingSession,
                }
              );
            }

            // SECURITY: Never auto-recover from replay attacks
            // (MESSAGE_DUPLICATE). Replaying a PreKeyMessage could allow an
            // attacker to bypass fingerprint checks. A sender with a stale
            // bundle raises PREKEY_NOT_FOUND, for example on a Kyber prekey ID
            // mismatch, and SESAME retry recovers from it. A wipe after the
            // read refused the commit: the read state is gone, so no other
            // candidate applies.
            if (
              isSessionWiped(innerError) ||
              (innerError instanceof EncryptionError &&
                (innerError.code === EncryptionErrorCode.MESSAGE_DUPLICATE ||
                  innerError.code === EncryptionErrorCode.PREKEY_NOT_FOUND))
            ) {
              throw innerError;
            }

            // Auto-recovery: if PreKeyMessage fails on existing session, archive and retry once
            // This handles legitimate cases like key rotation or device reset, NOT replays
            if (
              isPreKeyMessage &&
              hadExistingSession &&
              !preKeyMatchedExistingSession &&
              !retriedAfterArchive
            ) {
              retriedAfterArchive = true;
              ctx.logger.warn(
                'PreKeyMessage decryption failed on existing session - will archive and retry',
                {
                  category: 'E2EE',
                  data: {
                    error: innerError instanceof Error ? innerError.message : String(innerError),
                    remoteAddress: ProtocolAddress.toString(remoteAddress),
                  },
                }
              );
              continue; // Try again with archived session
            }

            // SESAME §3.2: For RatchetMessages, try next archived session candidate
            // This supports decryption of delayed messages that were encrypted with a now-archived session
            if (!isPreKeyMessage && currentCandidateIndex < sessionCandidates.length) {
              const nextCandidate = sessionCandidates[currentCandidateIndex++];
              session = cloneSessionStateForDecryptAttempt(nextCandidate.session);
              usedArchivedCandidate =
                !nextCandidate.isActive && nextCandidate.baseKey
                  ? { baseKey: nextCandidate.baseKey }
                  : null;

              ctx.logger.debug('Trying next archived session candidate after decryption failure', {
                category: 'E2EE',
                data: {
                  operation: 'decrypt-retry',
                  candidateIndex: currentCandidateIndex - 1,
                  totalCandidates: sessionCandidates.length,
                  isActive: nextCandidate.isActive,
                  error: innerError instanceof Error ? innerError.message : String(innerError),
                },
              });

              // Retry decryption with the newly assigned archived session candidate
              // Note: existingRecord is preserved to maintain archivedSessions
              continue;
            }

            throw innerError; // Re-throw if not recoverable
          }
        } // End of retry loop

        // Should never reach here - loop always returns or throws
        throw new EncryptionError(
          'Unexpected end of decrypt retry loop',
          EncryptionErrorCode.DECRYPTION_FAILED
        );
      } catch (error) {
        // Enhance MESSAGE_DUPLICATE errors with address context for better debugging
        if (
          error instanceof EncryptionError &&
          error.code === EncryptionErrorCode.MESSAGE_DUPLICATE
        ) {
          throw new DuplicatedMessageError(remoteAddress, {
            counter: error.context?.counter as number | undefined,
            epoch: error.context?.epoch as number | undefined,
          });
        }

        // L7: Decryption failure diagnostics
        // Log error details for debugging (variables in this outer scope only)
        ctx.logger.error('Decryption failed - diagnostic summary', {
          category: 'E2EE',
          data: {
            operation: 'decrypt-failed',
            remoteAddress: ProtocolAddress.toString(remoteAddress),
            errorCode: error instanceof EncryptionError ? error.code : 'UNKNOWN',
            errorMessage: error instanceof Error ? error.message : String(error),
            // Include context from inner EncryptionError if available
            errorContext: error instanceof EncryptionError ? error.context : undefined,
          },
        });

        // Preserve other specific EncryptionError codes
        if (error instanceof EncryptionError) {
          throw error;
        }
        throw new EncryptionError(
          'Failed to decrypt message',
          EncryptionErrorCode.DECRYPTION_FAILED,
          { originalError: error as Error }
        );
      }
    });
    // A deferred commit fails as the commit under the lock fails, with no
    // archive and retry: the repair waits for the session locks of the own
    // devices, and a decrypt again under the lock would defer again.
    await ctx.completeDeferredCommit(
      deferred,
      (error) =>
        new EncryptionError(
          'Failed to decrypt message',
          EncryptionErrorCode.DECRYPTION_FAILED,
          error.name === 'ReusedBaseKeyError' && deferredBaseKeySessionExists !== undefined
            ? { originalError: error, baseKeySessionExists: deferredBaseKeySessionExists }
            : { originalError: error }
        )
    );
    if (deferred !== null) logSaved?.();
    return decrypted;
  }
