/**
 * Initiator PQXDH session build, trust check, and commit helpers extracted from DefaultSignalProtocolManager.
 */



import { type Logger } from '../../logger';

import type { PreKeyBundle } from '../../keys';

import type { SignalProtocolLocalStore, SessionState, SessionRecord } from '../../types';

import {
  CURRENT_SESSION_RECORD_VERSION,
  SessionRecord as SessionRecordNS,
} from '../../types/session';
import type { Base64 } from '../../types/utils';
import {
  EncryptionError,
  EncryptionErrorCode,
  TrustDirection,
} from '../../types';

import { ProtocolAddress } from '../../types/address';
import type { ProtocolStrategyConfig } from '../../types';

import { resolveSCKAMode } from '../../types/protocol-config';

// DEFAULT_DEVICE_ID removed - device IDs must be explicitly provided
import * as CryptoUtils from '../crypto';
import { bytesToBase64, generateKyber768KeyPair } from '../crypto';
import * as SPQR from '../protocol/spqr';


import type { IdentityType } from '../../keys/types';

import { PREKEY_ALGORITHM_X25519, verifyPreKeySignature } from '../../keys/prekey-signature';
import { SessionBuilder } from '../session';


import { SessionTrust, type DeferredOwnCommit } from '../session/session-trust';


import {
  refuseUntrustedIdentity,
  type UntrustedIdentityObserver,
} from '../session/untrusted-identity';


export interface InitiatorHandshakeContext {
  readonly keyStorage: SignalProtocolLocalStore;
  readonly logger: Required<Logger>;
  readonly localUserId: string | null;
  readonly localDeviceId: number | null;
  readonly protocolStrategy?: ProtocolStrategyConfig;
  readonly trust: SessionTrust;
  readonly onUntrustedIdentity?: UntrustedIdentityObserver;
  ensureInitialized(): Promise<void>;
}

export async function buildInitiatorSession(ctx: InitiatorHandshakeContext, 
    remoteAddress: ProtocolAddress,
    prekeyBundle: PreKeyBundle,
    recipientIdentityType: IdentityType
  ): Promise<SessionState> {
    const sessionId = ProtocolAddress.toString(remoteAddress);

    await ctx.ensureInitialized();

    // Validate local state is initialized (via generatePreKeyBundle)
    if (ctx.localDeviceId === null || !ctx.localUserId) {
      throw new EncryptionError(
        'Local identity not set. Call generatePreKeyBundle first.',
        EncryptionErrorCode.INITIALIZATION_FAILED
      );
    }

    // Step 1: Verify signed prekey signature using identity signing key
    const isValid = await verifyPreKeySignature(
      prekeyBundle.identity,
      PREKEY_ALGORITHM_X25519,
      prekeyBundle.ecSignedPreKey.keyId,
      prekeyBundle.ecSignedPreKey.publicKey,
      prekeyBundle.ecSignedPreKey.signature
    );

    if (!isValid) {
      throw new EncryptionError(
        'Invalid signed prekey signature',
        EncryptionErrorCode.SIGNATURE_VERIFICATION_FAILED
      );
    }

    // Reject a known identity change before doing handshake work. The final
    // atomic commit below repeats this decision against current durable state,
    // closing the race between this pre-check and session persistence.
    await assertTrustedForSending(ctx, remoteAddress, prekeyBundle.identity, recipientIdentityType);

    // Step 2: Get identity key and build session via SessionBuilder
    const myIdentityKey = await ctx.keyStorage.getIdentityKey();
    if (!myIdentityKey) {
      throw new EncryptionError(
        'Identity key not found',
        EncryptionErrorCode.INITIALIZATION_FAILED
      );
    }

    // Create local ProtocolAddress from class fields
    const localProtocolAddress = ProtocolAddress.create(ctx.localUserId, ctx.localDeviceId);

    const builderResult = await SessionBuilder.buildInitiatorSession({
      localAddress: localProtocolAddress,
      remoteAddress, // Already a ProtocolAddress
      identityKeyPair: myIdentityKey,
      prekeyBundle,
      recipientIdentityType,
      protocolStrategy: ctx.protocolStrategy,
      logger: ctx.logger,
    });

    const { sessionState, initialRootKeyForSPQR, usedPQXDH } = builderResult;

    // Step 3: Initialize Triple Ratchet (SPQR). PQXDH sessions always require SPQR v1.
    if (usedPQXDH && !initialRootKeyForSPQR) {
      throw new EncryptionError(
        'PQXDH session missing Triple Ratchet root material',
        EncryptionErrorCode.TRIPLE_RATCHET_REQUIRED,
        {
          operation: 'establishSession',
          role: 'initiator',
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
          operation: 'establishSession',
          role: 'initiator',
          usedPQXDH,
        }
      );
    }

    if (usedPQXDH && initialRootKeyForSPQR) {
      ctx.logger.breadcrumb('Initializing Triple Ratchet (SPQR) for post-quantum security', {
        category: 'E2EE',
        level: 'info',
        data: { sessionId, operation: 'triple-ratchet-init' },
      });

      try {
        // Resolve SCKA mode from protocol strategy
        const sckaMode = resolveSCKAMode(ctx.protocolStrategy);

        // SPQR Bootstrap (Section 3.10): Generate initial Kyber-768 key pair for Alice.
        // IMPORTANT: SPQR uses ML-KEM-768, not 1024, and is separate from the
        // Kyber-1024 of PQXDH. Alice needs to send her public key in the first
        // message so Bob can encapsulate to her.
        const initialKyberKeyPair = await generateKyber768KeyPair();
        const ourKyberPrivateKey = bytesToBase64(initialKyberKeyPair.privateKey);
        const ourKyberPublicKey = bytesToBase64(initialKyberKeyPair.publicKey);

        ctx.logger.debug('SPQR bootstrap: Generated initial Kyber-768 key pair (initiator)', {
          category: 'E2EE',
          data: {
            operation: 'triple-ratchet-init',
            publicKeyPreview: ourKyberPublicKey.substring(0, 30) + '...',
          },
        });

        // Initialize SPQR state for Alice (A2B direction) using original SK
        const spqrState = await SPQR.initializeSPQR({
          mode: sckaMode,
          initialRootKey: initialRootKeyForSPQR, // ✅ Original SK (same as Bob will use)
          direction: 'A2B',
          ourKyberPrivateKey, // ✅ Store private key for future decapsulation
          theirKyberPublicKey: null, // Will be received in Bob's first reply
          spqrLimits: ctx.protocolStrategy?.spqrLimits,
        });

        // SPQR Bootstrap: flag that first spqrSend() should generate keypair
        // spqrSend() handles lazy KEM. No pending fields needed
        spqrState.needsSendRatchet = true;

        // Add Triple Ratchet to session BEFORE zeroing the key
        // We zero only after the initialization succeeds
        sessionState.tripleRatchet = {
          spqrState: spqrState,
          enabled: true,
          enabledAt: Date.now(),
        };

        ctx.logger.breadcrumb('Triple Ratchet initialized with original SK', {
          category: 'E2EE',
          level: 'info',
          data: { sessionId, spqrEpoch: spqrState.epoch, needsSendRatchet: true },
        });
      } catch (spqrError) {
        // SPQR initialization failed - this is a critical error
        // Log and propagate the error rather than silently degrading
        ctx.logger.error('Triple Ratchet (SPQR) initialization failed', {
          category: 'E2EE',
          data: {
            sessionId,
            error: spqrError instanceof Error ? spqrError.message : String(spqrError),
          },
        });
        throw new EncryptionError(
          'Failed to initialize Triple Ratchet (SPQR)',
          EncryptionErrorCode.TRIPLE_RATCHET_REQUIRED,
          { originalError: spqrError as Error }
        );
      } finally {
        // Securely zero preserved SK after use (Signal Protocol Section 8.1)
        // Always zero the key whether initialization succeeded or failed
        CryptoUtils.secureZeroBytes(initialRootKeyForSPQR);
      }
    }

    return sessionState;
  }

  /**
   * Steps 4-5 of a session start: archive the current session of the record
   * and store the new session and its trust pin in one commit. The caller
   * holds the session lock of `remoteAddress` and runs it in
   * `runSessionStart`. `epoch` is the wipe epoch of the store that the
   * caller read under that lock before its first read. `storedRecord` is the
   * record that the caller read under that lock; without it, the commit
   * reads the record.
   *
   * @returns The base key of the new session, and the deferred commit when
   *   the commit must repair a stale own pin. The caller then gives the
   *   deferred commit to `completeDeferredStarts` after the release of its
   *   session lock.
   */
export async function commitInitiatorSession(ctx: InitiatorHandshakeContext, 
    remoteAddress: ProtocolAddress,
    prekeyBundle: PreKeyBundle,
    recipientIdentityType: IdentityType,
    sessionState: SessionState,
    epoch: number,
    storedRecord?: SessionRecord
  ): Promise<{ baseKey: Base64; deferred: DeferredOwnCommit | null }> {
    const sessionId = ProtocolAddress.toString(remoteAddress);
    let deferred: DeferredOwnCommit | null;

    // Steps 4-5: Pin/match the remote TOFU identity and persist the new
    // session at one durable commit point. A racing identity rotation must
    // fail closed without leaving either half of the state visible.
    try {
      // The new session archives the current session of the record and
      // keeps its archived sessions, as a received PreKeyMessage does. A
      // message that the peer encrypted on an older session then still
      // decrypts, also after a reset archived that session. A record of
      // an earlier version keeps no session: the commit replaces it.
      const stored = storedRecord ?? (await ctx.keyStorage.getSessionRecord(remoteAddress));
      const readSnapshot = ctx.trust.readSnapshot(remoteAddress, stored, epoch);
      const existing = stored?.version === CURRENT_SESSION_RECORD_VERSION ? stored : null;
      const record: SessionRecord = existing
        ? {
            ...SessionRecordNS.archiveCurrent(
              CryptoUtils.cloneProtocolState(existing),
              sessionState
            ),
            version: CURRENT_SESSION_RECORD_VERSION,
          }
        : {
            currentSession: sessionState,
            archivedSessions: {},
            version: CURRENT_SESSION_RECORD_VERSION,
          };
      // A new session that replaces a current session needs the own
      // sender keys again, so the same commit deletes the handoff rows
      // of the device in every group. A first session has no rows.
      // One Signal client replaces a session only after an archive, and the
      // archive deletes the rows. Here the bundle commit archives the
      // current session itself, so it deletes the rows too. The trust commit
      // decides from the record of the caller whether the session is the
      // first one, so a replacement reads no record after its first write.
      deferred = await ctx.trust.commit(
        {
          address: remoteAddress,
          record,
          contactIdentity: prekeyBundle.identity,
          contactIdentityType: recipientIdentityType,
          localIdentityType: sessionState.localIdentityType,
          senderKeyHandoffInvalidation: existing?.currentSession
            ? { userId: remoteAddress.userId, deviceId: remoteAddress.deviceId }
            : undefined,
        },
        readSnapshot,
        storedRecord
      );
    } catch (storageError) {
      if (storageError instanceof EncryptionError) {
        throw storageError;
      }
      throw new EncryptionError(
        `Failed to persist session trust for ${ProtocolAddress.toString(remoteAddress)}`,
        EncryptionErrorCode.KEY_STORAGE_ERROR,
        { originalError: storageError as Error }
      );
    }

    // A deferred commit logs the session after `completeDeferredStarts`.
    if (deferred === null) logSessionEstablished(ctx, sessionId);
    return { baseKey: sessionState.baseKey, deferred };
  }

export function logSessionEstablished(ctx: InitiatorHandshakeContext, sessionId: string): void {
    ctx.logger.breadcrumb('Session established', {
      category: 'E2EE',
      level: 'info',
      data: { sessionId },
    });
  }

  /** Refuse an identity that the trust decision does not trust for sending. */
export async function assertTrustedForSending(ctx: InitiatorHandshakeContext, 
    remoteAddress: ProtocolAddress,
    identity: PreKeyBundle['identity'],
    identityType: IdentityType
  ): Promise<void> {
    const isTrusted = await ctx.trust.isTrusted(
      remoteAddress,
      identity,
      TrustDirection.SENDING,
      identityType
    );
    if (!isTrusted) {
      throw refuseUntrustedIdentity(ctx.onUntrustedIdentity, {
        address: remoteAddress,
        identity,
        identityType,
        direction: TrustDirection.SENDING,
      });
    }
  }
