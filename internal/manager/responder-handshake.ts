/**
 * Responder PQXDH handshake extracted from DefaultSignalProtocolManager.
 */



import { type Logger } from '../../logger';

import type { KemOneTimePreKey, KyberPreKey, EcOneTimePreKey } from '../../keys';

import type { SignalProtocolLocalStore, PreKeyMessage, SessionState } from '../../types';



import { EncryptionError, EncryptionErrorCode } from '../../types';


import { ProtocolAddress } from '../../types/address';
import type { ProtocolStrategyConfig } from '../../types';

import { resolveSCKAMode } from '../../types/protocol-config';

// DEFAULT_DEVICE_ID removed - device IDs must be explicitly provided
import * as CryptoUtils from '../crypto';
import { bytesToBase64, generateKyber768KeyPair } from '../crypto';
import * as SPQR from '../protocol/spqr';





import { SessionBuilder } from '../session';








export interface ResponderHandshakeContext {
  readonly keyStorage: SignalProtocolLocalStore;
  readonly logger: Required<Logger>;
  readonly localUserId: string | null;
  readonly localDeviceId: number | null;
  readonly protocolStrategy?: ProtocolStrategyConfig;
}

export async function performX3DHResponder(ctx: ResponderHandshakeContext, 
    remoteAddress: ProtocolAddress,
    prekeyMessage: PreKeyMessage
  ): Promise<SessionState> {
    ctx.logger.breadcrumb('X3DH as responder (Bob)', {
      category: 'E2EE',
      level: 'info',
      data: {
        remoteAddress: ProtocolAddress.toString(remoteAddress),
        operation: 'x3dh',
        role: 'responder',
      },
    });

    // Step 1: Select the explicit recipient identity namespace. The wire value
    // is duplicated inside the MAC-authenticated SignalProtocolMessage, so key-ID
    // collisions cannot redirect an ACI message into the PNI store or vice versa.
    const usedSignedPreKeyId = prekeyMessage.usedSignedPreKeyId;
    const identityType = prekeyMessage.recipientIdentityType;
    const mySignedPreKey = await ctx.keyStorage.getEcSignedPreKey(
      usedSignedPreKeyId,
      identityType
    );

    // Step 2: Get Bob's identity key (using resolved identity type)
    const myIdentityKey = await ctx.keyStorage.getIdentityKey(identityType);
    if (!myIdentityKey) {
      throw new EncryptionError(
        `Identity key not found for ${identityType}`,
        EncryptionErrorCode.INITIALIZATION_FAILED
      );
    }

    // Validate identity DH key pair integrity before PQXDH
    // This catches storage corruption that causes MAC verification failures
    CryptoUtils.validateX25519KeyPair(
      myIdentityKey.dhKey.publicKey,
      myIdentityKey.dhKey.privateKey,
      'identityKey:dhKey'
    );

    // Step 3: Validate the signed prekey in the selected namespace.
    // Per X3DH Spec Section 4.4 - Bob should keep old signed prekeys for ~30 days
    // to handle in-flight messages that used the old key.
    if (!mySignedPreKey) {
      // CRITICAL: If Alice used a signed prekey we no longer have, the DH3 computation
      // will fail because we cannot compute DH(SPK_priv, alice_ephemeral_pub).
      //
      // This can happen when:
      // 1. Bob rotated his signed prekey AND the old one expired past the grace period
      // 2. Alice cached a very old prekey bundle
      //
      // The correct behavior is to FAIL and trigger a retry request, which will:
      // 1. Ask Alice to re-encrypt with a fresh prekey bundle
      // 2. Alice fetches Bob's current signed prekey and re-establishes session
      //
      // @see X3DH Spec Section 4.4 - signed prekey grace period handling
      ctx.logger.warn('Signed prekey not found in selected identity store', {
        category: 'E2EE',
        data: { requestedKeyId: usedSignedPreKeyId, identityType, operation: 'x3dh-responder' },
      });

      throw new EncryptionError(
        `Signed prekey not found in ${identityType} store (keyId=${usedSignedPreKeyId}) - sender may have stale prekey bundle. ` +
          'This typically happens when signed prekey was rotated and old one expired. ' +
          'A retry with fresh bundle is needed.',
        EncryptionErrorCode.PREKEY_NOT_FOUND,
        { signedPreKeyId: usedSignedPreKeyId }
      );
    }

    // Validate signed prekey pair integrity before PQXDH
    // This catches storage corruption that causes MAC verification failures
    CryptoUtils.validateX25519KeyPair(
      mySignedPreKey.publicKey,
      mySignedPreKey.privateKey,
      `signedPreKey:${usedSignedPreKeyId}`
    );

    // Step 4: Get Bob's one-time prekey if Alice used one
    let myOneTimePreKey: EcOneTimePreKey | null = null;
    if (prekeyMessage.usedOneTimePreKeyId !== undefined) {
      const oneTimePreKeys = await ctx.keyStorage.getEcOneTimePreKeys(identityType);
      myOneTimePreKey =
        oneTimePreKeys.find(
          (pk: EcOneTimePreKey) => pk.keyId === prekeyMessage.usedOneTimePreKeyId
        ) || null;

      if (!myOneTimePreKey) {
        // CRITICAL: If Alice used an EC one-time prekey, Bob MUST have it for PQXDH.
        // If Bob does not have it, the IKM will be different and decryption will fail.
        //
        // This happens when:
        // 1. Bob reinstalled the app (local SQLite wiped, server had stale prekeys)
        // 2. Alice fetched a stale prekey bundle before Bob's re-registration cleared them
        //
        // The correct behavior is to FAIL and trigger a retry request, which will:
        // 1. Ask Alice to re-encrypt with a fresh prekey bundle
        // 2. After the server-side fix, the fresh bundle will not have stale prekeys
        //
        // Note: While X3DH spec Section 3.3 allows optional one-time prekeys, if Alice
        // explicitly included one, Bob must have it - otherwise the IKM will differ.
        //
        // @see X3DH Spec Section 3.2 - one-time prekeys provide forward secrecy for first message
        throw new EncryptionError(
          'EC one-time prekey not found - sender may have stale prekey bundle. ' +
            'This typically happens after app reinstall. A retry with fresh bundle is needed.',
          EncryptionErrorCode.PREKEY_NOT_FOUND,
          { ecPreKeyId: prekeyMessage.usedOneTimePreKeyId }
        );
      }

      // Validate one-time prekey pair integrity before PQXDH
      // This catches storage corruption that causes MAC verification failures
      CryptoUtils.validateX25519KeyPair(
        myOneTimePreKey.publicKey,
        myOneTimePreKey.privateKey,
        `oneTimePreKey:${prekeyMessage.usedOneTimePreKeyId}`
      );
    }

    // Step 5: Get Bob's Kyber prekey if Alice used one (for PQXDH)
    let myKyberPreKey: KyberPreKey | null = null;
    let myKyberPreKeyInstanceId: string | null = null;
    if (prekeyMessage.usedKyberPreKeyId !== undefined && prekeyMessage.kyberCiphertext) {
      const retainedKyberPreKey = await ctx.keyStorage.getKyberPreKeyById(
        prekeyMessage.usedKyberPreKeyId,
        identityType
      );

      if (!retainedKyberPreKey) {
        ctx.logger.warn('Kyber prekey not found for PQXDH message; aborting session', { category: 'E2EE', data: { kyberPreKeyId: prekeyMessage.usedKyberPreKeyId } });
        throw new EncryptionError(`Kyber prekey ${prekeyMessage.usedKyberPreKeyId} not found in local storage`, EncryptionErrorCode.PREKEY_NOT_FOUND, { kyberPreKeyId: prekeyMessage.usedKyberPreKeyId });
      } else {
        const retrievedKyberPreKey = retainedKyberPreKey.preKey;
        // BUG #7 FIX: Validate that the Kyber prekey ID matches what Alice used.
        // If IDs do not match, Alice encapsulated to a DIFFERENT key than we
        // have locally. Decapsulation would then produce a wrong shared secret
        // and a MAC failure.
        // Instead of silently proceeding to fail, detect this early and trigger retry.
        const keyIdMatches = prekeyMessage.usedKyberPreKeyId === retrievedKyberPreKey.keyId;

        ctx.logger.info('Bob X3DH: Kyber prekey lookup (Bug #7 diagnostic)', {
          category: 'E2EE',
          data: {
            usedKyberPreKeyIdFromMessage: prekeyMessage.usedKyberPreKeyId,
            foundKyberKeyId: retrievedKyberPreKey.keyId,
            keyIdMatches,
            myKyberPreKeyPub: retrievedKyberPreKey.publicKey.substring(0, 32),
          },
        });

        if (!keyIdMatches) {
          // BUG #7 FIX: Kyber prekey ID mismatch - sender has stale bundle
          // Per PQXDH §4.13: Identifier collisions cause MAC verification failures.
          // Instead of proceeding and failing at MAC verification, throw early so the
          // retry mechanism (Bug #3/#4) can request sender to fetch fresh bundle.
          ctx.logger.warn('Kyber prekey ID mismatch - sender has stale bundle', {
            category: 'E2EE',
            data: {
              operation: 'x3dh-responder',
              senderUsedKeyId: prekeyMessage.usedKyberPreKeyId,
              localKeyId: retrievedKyberPreKey.keyId,
              reason: 'Alice encapsulated to old Kyber key, Bob cannot decapsulate correctly',
            },
          });

          throw new EncryptionError(
            `Kyber prekey ID mismatch: sender used keyId=${prekeyMessage.usedKyberPreKeyId}, ` +
              `but local storage has keyId=${retrievedKyberPreKey.keyId}. ` +
              'Sender may have stale prekey bundle. A retry with fresh bundle is needed.',
            EncryptionErrorCode.PREKEY_NOT_FOUND,
            {
              kyberPreKeyId: prekeyMessage.usedKyberPreKeyId,
              localKyberKeyId: retrievedKyberPreKey.keyId,
            }
          );
        }

        myKyberPreKey = retrievedKyberPreKey;
        myKyberPreKeyInstanceId = retainedKyberPreKey.instanceId;
      }
    }

    // Step 5b: Get Bob's KEM one-time prekey if Alice used one (for per-session post-quantum forward secrecy)
    let myKemOneTimePreKey: KemOneTimePreKey | null = null;

    // Diagnostic: Log KEM one-time fields from received PreKeyMessage for debugging IKM mismatch
    ctx.logger.debug('Received PreKeyMessage KEM one-time fields', {
      category: 'E2EE',
      data: {
        operation: 'x3dh-responder-kem-check',
        usedKemOneTimePreKeyId: prekeyMessage.usedKemOneTimePreKeyId,
        typeofKeyId: typeof prekeyMessage.usedKemOneTimePreKeyId,
        hasKemCiphertext: !!prekeyMessage.kemOneTimePreKeyCiphertext,
        kemCiphertextLen: prekeyMessage.kemOneTimePreKeyCiphertext?.length,
        conditionResult:
          prekeyMessage.usedKemOneTimePreKeyId !== undefined &&
          !!prekeyMessage.kemOneTimePreKeyCiphertext,
      },
    });

    if (
      prekeyMessage.usedKemOneTimePreKeyId !== undefined &&
      prekeyMessage.kemOneTimePreKeyCiphertext
    ) {
      myKemOneTimePreKey = await ctx.keyStorage.getKemOneTimePreKey(
        prekeyMessage.usedKemOneTimePreKeyId,
        identityType
      );
      if (!myKemOneTimePreKey) {
        // CRITICAL: If Alice used a KEM one-time prekey, Bob MUST have it for decapsulation.
        // If Bob does not have it, the IKM will be different and decryption will fail.
        //
        // This happens when:
        // 1. Bob reinstalled the app (local SQLite wiped, server had stale prekeys)
        // 2. Alice fetched a stale prekey bundle before Bob's re-registration cleared them
        //
        // The correct behavior is to FAIL and trigger a retry request, which will:
        // 1. Ask Alice to re-encrypt with a fresh prekey bundle
        // 2. After the server-side fix, the fresh bundle will not have stale prekeys
        //
        // @see X3DH Spec Section 3.2 - one-time prekeys provide forward secrecy for first message
        throw new EncryptionError(
          'KEM one-time prekey not found - sender may have stale prekey bundle. ' +
            'This typically happens after app reinstall. A retry with fresh bundle is needed.',
          EncryptionErrorCode.PREKEY_NOT_FOUND,
          { kemPreKeyId: prekeyMessage.usedKemOneTimePreKeyId }
        );
      }
    }

    // Step 6: Create local address for session builder
    if (!ctx.localUserId || ctx.localDeviceId === null) {
      throw new EncryptionError(
        'Local user ID or device ID not set. Call generatePreKeyBundle first.',
        EncryptionErrorCode.INITIALIZATION_FAILED
      );
    }
    const localAddressUserId =
      identityType === 'pni' ? `pni-${ctx.localUserId}` : ctx.localUserId;
    const localAddress = ProtocolAddress.create(localAddressUserId, ctx.localDeviceId);

    // Step 7: Build session via SessionBuilder (handles all key agreement)
    const builderResult = await SessionBuilder.buildResponderSession({
      localAddress,
      remoteAddress,
      identityKeyPair: myIdentityKey,
      prekeyMessage,
      ecSignedPreKey: mySignedPreKey,
      ecOneTimePreKey: myOneTimePreKey,
      kemLastResortPreKey: myKyberPreKey,
      kemOneTimePreKey: myKemOneTimePreKey,
      protocolStrategy: ctx.protocolStrategy,
      logger: ctx.logger,
    });

    const { sessionState, usedPQXDH, initialRootKeyForSPQR } = builderResult;

    ctx.logger.debug('performX3DHResponder: Received builder result', {
      category: 'E2EE',
      data: {
        operation: 'x3dh-responder',
        usedPQXDH,
        hasInitialRootKeyForSPQR: !!initialRootKeyForSPQR,
        initialRootKeyLength: initialRootKeyForSPQR?.length,
      },
    });

    // Defer one-time prekey deletion and reusable-key replay insertion until
    // the first successful decryption so a corrupted message leaves no residue.
    if (myOneTimePreKey || myKemOneTimePreKey || myKyberPreKey) {
      sessionState.pendingPreKeyDeletion = {
        oneTimePreKeyId: myOneTimePreKey?.keyId,
        kemOneTimePreKeyId: myKemOneTimePreKey?.keyId,
        kyberPreKeyUse:
          myKyberPreKey && myKyberPreKeyInstanceId
            ? {
                kyberPreKeyId: myKyberPreKey.keyId,
                kyberPreKeyInstanceId: myKyberPreKeyInstanceId,
                signedPreKeyId: mySignedPreKey.keyId,
                baseKeyBytes: Array.from(
                  CryptoUtils.base64ToBytes(prekeyMessage.senderEphemeralKey)
                ),
              }
            : undefined,
        identityType,
      };
      ctx.logger.debug('Deferred prekey deletion until first successful decryption', {
        category: 'E2EE',
        data: { ecKeyId: myOneTimePreKey?.keyId, kemKeyId: myKemOneTimePreKey?.keyId },
      });
    }

    // Step 8: Initialize Triple Ratchet (SPQR). PQXDH sessions always require SPQR v1.
    if (usedPQXDH && !initialRootKeyForSPQR) {
      throw new EncryptionError(
        'PQXDH session missing Triple Ratchet root material',
        EncryptionErrorCode.TRIPLE_RATCHET_REQUIRED,
        {
          operation: 'performX3DHResponder',
          role: 'responder',
          usedPQXDH,
          hasInitialRootKeyForSPQR: !!initialRootKeyForSPQR,
        }
      );
    }

    if (!usedPQXDH) {
      throw new EncryptionError(
        'Session establishment requires PQXDH',
        EncryptionErrorCode.TRIPLE_RATCHET_REQUIRED,
        {
          operation: 'performX3DHResponder',
          role: 'responder',
          usedPQXDH,
        }
      );
    }

    if (usedPQXDH && initialRootKeyForSPQR) {
      ctx.logger.breadcrumb('Initializing Triple Ratchet (SPQR) as responder', {
        category: 'E2EE',
        level: 'info',
        data: {
          baseKey: sessionState.baseKey.substring(0, 20),
          operation: 'triple-ratchet-init',
          role: 'responder',
        },
      });

      try {
        // Resolve SCKA mode from protocol strategy
        const sckaMode = resolveSCKAMode(ctx.protocolStrategy);

        // SPQR Bootstrap (Section 3.10): Generate initial Kyber-768 key pair for Bob.
        // IMPORTANT: SPQR uses ML-KEM-768, not 1024, and is separate from the
        // Kyber-1024 of PQXDH. Bob needs to send his public key in his first
        // reply so Alice can encapsulate to him.
        const initialKyberKeyPair = await generateKyber768KeyPair();
        const ourKyberPrivateKey = bytesToBase64(initialKyberKeyPair.privateKey);
        const ourKyberPublicKey = bytesToBase64(initialKyberKeyPair.publicKey);

        ctx.logger.debug('SPQR bootstrap: Generated initial Kyber-768 key pair (responder)', {
          category: 'E2EE',
          data: {
            operation: 'triple-ratchet-init',
            publicKeyPreview: ourKyberPublicKey.substring(0, 30) + '...',
          },
        });

        // Initialize SPQR state for Bob (B2A direction).
        // Per Signal Protocol Section 5.4, initialize epoch 0 chains only, with
        // no ratchet step yet. The theirKyberPublicKey field starts null, and
        // spqrRecv populates it when decrypting Alice's first message, whose
        // pqRatchet field carries her Kyber public key.
        const spqrState = await SPQR.initializeSPQR({
          mode: sckaMode,
          initialRootKey: initialRootKeyForSPQR,
          direction: 'B2A',
          ourKyberPrivateKey, // ✅ Store private key for future decapsulation
          theirKyberPublicKey: null, // Populated by spqrRecv during first decrypt
          spqrLimits: ctx.protocolStrategy?.spqrLimits,
        });

        // SPQR Bootstrap: flag that first spqrSend() should generate keypair
        // spqrSend() handles lazy KEM. No pending fields needed
        spqrState.needsSendRatchet = true;

        // Add Triple Ratchet to session BEFORE zeroing the key
        // We zero only after the initialization succeeds
        sessionState.tripleRatchet = { spqrState: spqrState, enabled: true, enabledAt: Date.now() };

        ctx.logger.breadcrumb('Triple Ratchet initialized (responder)', {
          category: 'E2EE',
          level: 'info',
          data: {
            baseKey: sessionState.baseKey.substring(0, 20),
            spqrEpoch: spqrState.epoch,
            role: 'responder',
            needsSendRatchet: true,
            hasTheirKyberPublicKey: false, // Populated by spqrRecv during first decrypt
          },
        });
      } catch (spqrError) {
        // SPQR initialization failed - this is a critical error
        // Log and propagate the error rather than silently degrading
        ctx.logger.error('Triple Ratchet (SPQR) initialization failed (responder)', {
          category: 'E2EE',
          data: {
            baseKey: sessionState.baseKey.substring(0, 20),
            error: spqrError instanceof Error ? spqrError.message : String(spqrError),
          },
        });
        throw new EncryptionError(
          'Failed to initialize Triple Ratchet (SPQR) as responder',
          EncryptionErrorCode.TRIPLE_RATCHET_REQUIRED,
          { originalError: spqrError as Error }
        );
      } finally {
        // Securely zero preserved SK after use (Signal Protocol Section 8.1)
        // Always zero the key whether initialization succeeded or failed
        CryptoUtils.secureZeroBytes(initialRootKeyForSPQR);
      }
    }

    ctx.logger.breadcrumb('Responder session established (lazy init)', {
      category: 'E2EE',
      level: 'info',
      data: {
        baseKey: sessionState.baseKey.substring(0, 20),
        operation: 'x3dh',
        role: 'responder',
        usedPQXDH,
        lazyInit: true,
        // Chain keys are undefined until first DHRatchet during decrypt
        CKsSet: sessionState.CKs !== undefined,
        CKrSet: sessionState.CKr !== undefined,
      },
    });

    return sessionState;
  }
