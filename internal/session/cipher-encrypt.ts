/**
 * Double Ratchet / Triple Ratchet message encryption extracted from SessionCipher.
 */

import { type Logger } from '../../logger';

import {
  MAX_UNACKNOWLEDGED_SESSION_AGE_MS,
  type ProtocolStrategyConfig,
} from '../../types/protocol-config';
import type { Ciphertext, IdentityType } from '../../keys';

import { encodeCompositeIdentityV1 } from '../../keys/identity';

import type { SignalProtocolLocalStore, SessionState, SessionRecord } from '../../types';

import { CURRENT_SESSION_RECORD_VERSION } from '../../types/session';

import { EncryptionError, EncryptionErrorCode, TrustDirection } from '../../types';

import { refuseUntrustedIdentity, type UntrustedIdentityObserver } from './untrusted-identity';
import { ProtocolAddress } from '../../types/address';

import * as CryptoUtils from '../crypto';
import { deriveSendingKey as moduleDeriveKey } from '../protocol/double-ratchet';


// Black-box SPQR API
// DH ratchet is purely classical. ALL PQ work happens inside spqrSend/spqrRecv
import { spqrSend } from '../protocol/spqr';

import type { SessionEstablishmentCallback } from './types';


import { assertValidatedSession, cleanupExpiredMessageKeys } from './ratchet';


import { validateSessionKeyOwnership, validateSessionStateIntegrity } from './validation';

import { sessionLockKey, type RecordLock } from './record-locks';
import { SessionTrust, type DeferredOwnCommit } from './session-trust';
import { wipeEpoch } from './wipe-epoch';


import type { DoubleRatchetState } from '../protocol/double-ratchet';
import { encodeSignalProtocolMessage, encodePreKeySignalProtocolMessage, frameSignalProtocolMessage, framePreKeySignalProtocolMessage, makeVersionByte, serializeSignalProtocolMessageAddresses } from '../encoding/proto';

import { computeCompositeIdentityMessageMac } from './identity-binding';

export interface SessionCipherContext {
  readonly keyStorage: SignalProtocolLocalStore;
  readonly logger: Required<Logger>;
  readonly establishSession: SessionEstablishmentCallback;
  readonly lock: RecordLock;
  readonly maxSkip: number;
  readonly protocolStrategy?: ProtocolStrategyConfig;
  readonly trust: SessionTrust;
  readonly onUntrustedIdentity?: UntrustedIdentityObserver;
  wrapSession(session: SessionState): SessionRecord;
  markSessionAcknowledged(session: SessionState): void;
  completeDeferredCommit(
    deferred: DeferredOwnCommit | null,
    failure: (error: Error) => EncryptionError
  ): Promise<void>;
}

function identityTypeToWire(identityType: IdentityType): 1 | 2 {
  return identityType === 'aci' ? 1 : 2;
}

export function cloneSessionStateForDecryptAttempt(session: SessionState): SessionState {
  return CryptoUtils.cloneProtocolState(session);
}

export async function encryptSessionMessage(ctx: SessionCipherContext, remoteAddress: ProtocolAddress, plaintext: string, metadataOut?: { ratchetKey?: string }): Promise<Ciphertext> {
    let deferred = null as DeferredOwnCommit | null;
    const encrypted = await ctx.lock.acquire(sessionLockKey(remoteAddress), async () => {
      try {
        const epoch = wipeEpoch(ctx.keyStorage);
        const record = await ctx.keyStorage.getSessionRecord(remoteAddress);
        if (record && record.version !== CURRENT_SESSION_RECORD_VERSION) {
          await ctx.keyStorage.deleteSessionRecord(remoteAddress);
          throw new EncryptionError(
            `Unsupported session record version ${record.version}; session was reset`,
            EncryptionErrorCode.SESSION_NOT_FOUND
          );
        }
        const readSnapshot = ctx.trust.readSnapshot(remoteAddress, record, epoch);
        const session = record?.currentSession
          ? cloneSessionStateForDecryptAttempt(record.currentSession)
          : null;
        if (!session) {
          throw new EncryptionError(
            `No session found for ${ProtocolAddress.toString(remoteAddress)}`,
            EncryptionErrorCode.SESSION_NOT_FOUND
          );
        }

        validateSessionStateIntegrity(session, ctx.logger);

        // Validate session has required DH keys (narrows type for structural typing)
        assertValidatedSession(session, 'encrypt');

        // Reject untrusted identities before advancing the send chain.
        const isTrusted = await ctx.trust.isTrusted(
          remoteAddress,
          session.remoteIdentity,
          TrustDirection.SENDING,
          session.remoteIdentityType
        );
        if (!isTrusted) {
          throw refuseUntrustedIdentity(ctx.onUntrustedIdentity, {
            address: remoteAddress,
            identity: session.remoteIdentity,
            identityType: session.remoteIdentityType,
            direction: TrustDirection.SENDING,
          });
        }

        // Reject expired, unacknowledged PreKey sessions.
        // PreKey sessions that have not received a reply within 30 days are rejected
        if (session.hasReceivedMessage === false) {
          const sessionAge = Date.now() - session.createdAt;
          if (sessionAge > MAX_UNACKNOWLEDGED_SESSION_AGE_MS) {
            throw new EncryptionError(
              'Unacknowledged session expired (no reply received within 30 days)',
              EncryptionErrorCode.SESSION_NOT_FOUND,
              {
                sessionAge: Math.floor(sessionAge / (24 * 60 * 60 * 1000)),
                maxAge: 30,
                remoteAddress: ProtocolAddress.toString(remoteAddress),
              }
            );
          }
        }

        // Validate session key ownership to detect corrupted sessions BEFORE encrypting
        // This prevents sending messages that the recipient cannot decrypt
        const signedPreKey = await ctx.keyStorage.getEcSignedPreKey();
        if (signedPreKey) {
          validateSessionKeyOwnership(session, signedPreKey.publicKey, ctx.logger);
        }

        // Cleanup expired message keys before encryption (Section 8.4)
        cleanupExpiredMessageKeys(session, undefined, ctx.logger);

        // Step 1: Derive message key using ratchet (Triple or Double)
        // Session is now validated - passes directly to double-ratchet via structural typing
        const originalNs = session.Ns;

        let finalMessageKey: Uint8Array;
        let pqMessageKeySalt: Uint8Array | undefined;
        let pqRatchetBytes: Uint8Array | undefined;

        if (session.tripleRatchet?.enabled && session.tripleRatchet.spqrState) {
          // Triple Ratchet: Combined EC + PQ key derivation (Section 6)
          ctx.logger.debug('Triple Ratchet: Deriving combined EC + PQ message key', {
            category: 'E2EE',
            data: {
              operation: 'triple-ratchet-encrypt',
              counter: session.Ns,
              spqrEpoch: session.tripleRatchet.spqrState.epoch,
            },
          });

          // Step A: EC message key from Double Ratchet
          const ecResult = await moduleDeriveKey(session as DoubleRatchetState, ctx.logger);

          // Step B: PQ message key + opaque bytes from black-box SPQR
          // spqrSend handles ALL PQ: lazy KEM, version capability, key derivation
          const spqrResult = await spqrSend(
            session.tripleRatchet.spqrState,
            ctx.logger,
            ctx.protocolStrategy
          );
          if (spqrResult.msgBytes.length > 0) {
            pqRatchetBytes = spqrResult.msgBytes;
          }

          // Step C: Use profile key expansion:
          // EC message key as input key material + PQ message key as optional HKDF salt.
          if (spqrResult.messageKey) {
            finalMessageKey = ecResult.messageKey;
            pqMessageKeySalt = spqrResult.messageKey;
          } else {
            finalMessageKey = ecResult.messageKey;
          }

          ctx.logger.breadcrumb('Triple Ratchet: Combined EC + PQ message keys', {
            category: 'E2EE',
            level: 'debug',
            data: {
              operation: 'triple-ratchet-encrypt',
              ecMessageNumber: session.Ns - 1,
              hasPqRatchet: !!pqRatchetBytes,
              hasPqKey: !!pqMessageKeySalt,
            },
          });
        } else {
          // Double Ratchet only: EC key derivation
          ctx.logger.debug('Double Ratchet: Deriving EC message key', {
            category: 'E2EE',
            data: { operation: 'encrypt', counter: session.Ns, hasChainKey: !!session.CKs },
          });

          // Pass session directly - mutations happen in place
          const doubleResult = await moduleDeriveKey(session as DoubleRatchetState, ctx.logger);
          finalMessageKey = doubleResult.messageKey;
        }

        // No applyRatchetState needed - mutations happened directly on session

        // Step 2: Expand message key to 80 bytes (32 enc + 32 auth + 16 IV)
        // using profile optional salt for Triple Ratchet.
        let encryptionKey: Uint8Array | undefined;
        let authKey: Uint8Array | undefined;
        let iv: Uint8Array | undefined;
        let protobufFramedSignalProtocolMsg: Uint8Array | undefined;
        let authenticatedRecipientIdentityType: 1 | 2 | undefined;
        try {
          ({ encryptionKey, authKey, iv } = await CryptoUtils.expandMessageKey(
            finalMessageKey,
            pqMessageKeySalt
          ));

          // Step 3: Prepare plaintext header components (Section 3 variant)
          const ratchetKey = session.DHs.publicKey;
          const previousCounter = session.PN;
          const counter = originalNs;

          ctx.logger.debug('Preparing plaintext message header', {
            category: 'E2EE',
            data: { operation: 'encrypt', counter, previousCounter },
          });

          // Step 4: Pad and encrypt plaintext with AES-256-CBC (encrypt-only, MAC computed separately)
          // ISO/IEC 7816-4 padding reduces plaintext-length disclosure.
          const plaintextBytes = CryptoUtils.stringToBytes(plaintext);
          const paddedPlaintext = CryptoUtils.padMessage(plaintextBytes);
          const ciphertextBytes = await CryptoUtils.aesCbcEncryptBytes(
            encryptionKey,
            iv,
            paddedPlaintext
          );

          // Step 5: Compute identity-bound MAC (Section 3 variant)
          // MAC input: MESSAGE_VERSION_BYTE || sender_identity_key || receiver_identity_key || serialized_header || ciphertext
          // Per Signal Protocol Section 3 - "associated_data SHOULD contain sender's and receiver's identity public keys"

          {
            // Protobuf wire format: encode SignalProtocolMessage, compute the pinned-reference MAC shape.
            const ratchetKeyBytes33 = CryptoUtils.ensureSerializedPublicKey(
              CryptoUtils.base64ToBytes(ratchetKey)
            );

            // pqRatchetBytes is already opaque bytes from spqrSend() above

            if (session.unacknowledgedPreKeyMessage === true) {
              if (!session.recipientIdentityType) {
                throw new EncryptionError(
                  'Initiator session is missing its recipient identity namespace',
                  EncryptionErrorCode.SESSION_CORRUPTED
                );
              }
              authenticatedRecipientIdentityType = identityTypeToWire(
                session.recipientIdentityType
              );
            }

            // Encode SignalProtocolMessage protobuf (no version byte or MAC yet)
            const protobufBytes = encodeSignalProtocolMessage({
              ratchetKey: ratchetKeyBytes33,
              counter,
              previousCounter,
              ciphertext: ciphertextBytes,
              pqRatchet: pqRatchetBytes,
              addresses: serializeSignalProtocolMessageAddresses(
                session.localAddress,
                remoteAddress
              ),
              recipientIdentityType: authenticatedRecipientIdentityType,
            });

            // Build serializedForMac: version_byte + protobuf_bytes (everything except trailing MAC)
            const serializedForMac = new Uint8Array(1 + protobufBytes.length);
            serializedForMac[0] = makeVersionByte();
            serializedForMac.set(protobufBytes, 1);

            // Bind both locally-derived composite identity commitments.
            const macBytes = computeCompositeIdentityMessageMac(
              authKey,
              session.localIdentity,
              session.remoteIdentity,
              serializedForMac
            );

            // Frame: [version_byte][protobuf_bytes][MAC(8)]
            protobufFramedSignalProtocolMsg = frameSignalProtocolMessage(protobufBytes, macBytes);
          }
        } finally {
          if (pqMessageKeySalt) {
            CryptoUtils.secureZeroBytes(pqMessageKeySalt);
            pqMessageKeySalt = undefined;
          }

          // Best-effort overwrite owned message-key bytes after use.
          CryptoUtils.secureZeroBytes(finalMessageKey);
          if (encryptionKey) CryptoUtils.secureZeroBytes(encryptionKey);
          if (authKey) CryptoUtils.secureZeroBytes(authKey);
          if (iv) CryptoUtils.secureZeroBytes(iv);
        }

        // Step 6: Check if this should be a PreKeyMessage.
        // Uses persistent flag so that if the first PreKeyMessage is lost,
        // subsequent messages are still sent as PreKeyMessages until
        // acknowledged.
        const shouldSendPreKeyMessage = session.unacknowledgedPreKeyMessage === true;

        if (shouldSendPreKeyMessage) {
          ctx.logger.breadcrumb(
            'Created PreKeyMessage for session establishment (initiator first message)',
            {
              category: 'E2EE',
              level: 'info',
              data: {
                messageType: 'PreKeyMessage',
                role: 'initiator',
                // Diagnostic: KEM one-time prekey fields for debugging IKM mismatch
                usedKemOneTimePreKeyId: session.usedKemOneTimePreKeyId,
                hasKemOneTimeCiphertext: !!session.kemOneTimePreKeyCiphertext,
                kemOneTimeCiphertextLen: session.kemOneTimePreKeyCiphertext?.length,
              },
            }
          );
        } else if (session.Ns === 0) {
          ctx.logger.breadcrumb('Sending regular RatchetMessage (responder first send, Ns=0)', {
            category: 'E2EE',
            level: 'info',
            data: { messageType: 'RatchetMessage', role: 'responder', Ns: 0 },
          });
        }

        // Step 8: Update session state
        const now = Date.now();
        session.lastUsedAt = now;

        // Snapshot PQXDH fields for protobuf PreKeySignalProtocolMessage encoding.
        // Retain the complete PreKeySignalProtocolMessage material until the session is
        // acknowledged so a lost first message can be retried.
        const kyberCiphertextForPreKey = session.kyberCiphertext;
        const kemOneTimeCiphertextForPreKey = session.kemOneTimePreKeyCiphertext;

        // Note: spqrSend() already clears pending Kyber data and marks version capability sent

        // Serialize: protobuf binary transport format
        let encodedCiphertext: Ciphertext;
        if (shouldSendPreKeyMessage) {
          // Wrap inner framed SignalProtocolMessage in PreKeySignalProtocolMessage protobuf
          const identityKeyForPreKey = await ctx.keyStorage.getIdentityKey();
          if (!identityKeyForPreKey) {
            throw new EncryptionError(
              'Identity key not found for PreKeySignalProtocolMessage encoding',
              EncryptionErrorCode.INITIALIZATION_FAILED
            );
          }
          const preKeyProtobuf = encodePreKeySignalProtocolMessage({
            ecOneTimePreKeyId: session.usedOneTimePreKeyId,
            baseKey: CryptoUtils.ensureSerializedPublicKey(
              CryptoUtils.base64ToBytes(session.DHs.publicKey)
            ),
            identityKey: encodeCompositeIdentityV1(session.localIdentity),
            message: protobufFramedSignalProtocolMsg!, // field 4 = complete framed inner SignalProtocolMessage
            registrationId: session.localRegistrationId,
            ecSignedPreKeyId: session.usedSignedPreKeyId!,
            recipientIdentityType: authenticatedRecipientIdentityType!,
            kemLastResortPreKeyId: session.usedKyberPreKeyId,
            kemLastResortCiphertext: kyberCiphertextForPreKey
              ? CryptoUtils.base64ToBytes(kyberCiphertextForPreKey)
              : undefined,
            kemOneTimePreKeyId: session.usedKemOneTimePreKeyId,
            kemOneTimeCiphertext: kemOneTimeCiphertextForPreKey
              ? CryptoUtils.base64ToBytes(kemOneTimeCiphertextForPreKey)
              : undefined,
          });
          encodedCiphertext = CryptoUtils.bytesToBase64(
            framePreKeySignalProtocolMessage(preKeyProtobuf)
          ) as Ciphertext;
        } else {
          encodedCiphertext = CryptoUtils.bytesToBase64(
            protobufFramedSignalProtocolMsg!
          ) as Ciphertext;
        }

        // Preserve archivedSessions and fold SESAME send metadata into the single commit.
        const baseRecord = record ? { ...record, currentSession: session } : ctx.wrapSession(session);
        const recordToStore: SessionRecord = {
          ...baseRecord,
          metadata: { ...baseRecord.metadata, lastSentAt: now, lastUsedAt: now, messagesSent: (baseRecord.metadata?.messagesSent ?? 0) + 1 },
        };
        deferred = await ctx.trust.commit({
          address: remoteAddress, record: recordToStore,
          contactIdentity: session.remoteIdentity, contactIdentityType: session.remoteIdentityType, localIdentityType: session.localIdentityType,
        }, readSnapshot, record);
        if (metadataOut) metadataOut.ratchetKey = session.DHs.publicKey;
        return encodedCiphertext;
      } catch (error) {
        // Preserve specific error codes (e.g., SESSION_CORRUPTED from validation)
        if (error instanceof EncryptionError) {
          throw error;
        }
        throw new EncryptionError(
          'Failed to encrypt message',
          EncryptionErrorCode.ENCRYPTION_FAILED,
          { originalError: error as Error }
        );
      }
    });
    await ctx.completeDeferredCommit(
      deferred,
      (error) =>
        new EncryptionError('Failed to encrypt message', EncryptionErrorCode.ENCRYPTION_FAILED, {
          originalError: error,
        })
    );
    return encrypted;
  }
