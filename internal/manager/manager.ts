/**
 * Signal Protocol Manager
 *
 * Core implementation of the Signal Protocol for end-to-end encrypted messaging.
 * This module orchestrates the complete encryption lifecycle including key generation,
 * session establishment, message encryption/decryption, and key rotation.
 *
 * @module protocol/manager
 *
 * ## Architecture Overview
 *
 * The manager coordinates three main cryptographic components:
 *
 * 1. **PQXDH Key Agreement** - Establishes shared secrets for new sessions
 *    - PQXDH: X25519 Diffie-Hellman combined with ML-KEM-1024. Every new
 *      session requires it.
 *
 * 2. **Double Ratchet Algorithm** - Provides forward secrecy per message
 *    - Symmetric-key ratchet for message key derivation
 *    - Diffie-Hellman ratchet for recovering from key compromise
 *
 * 3. **Key Management** - Handles identity, prekeys, and rotation
 *    - Identity keys: Long-lived, per-user Ed25519 signing + X25519 DH
 *    - Signed prekeys: Weekly rotation, signed by identity key
 *    - One-time prekeys: Single-use, consumed atomically
 *    - Kyber prekeys: Post-quantum ML-KEM-1024 keys
 *
 * ## Thread Safety
 *
 * Uses the per-session lock of the store to prevent race conditions during
 * concurrent encrypt/decrypt operations. Different sessions do not block each
 * other.
 *
 * ## Specification References
 *
 * @see https://signal.org/docs/specifications/x3dh/ - X3DH key agreement
 * @see https://signal.org/docs/specifications/doubleratchet/ - Double Ratchet
 * @see https://signal.org/docs/specifications/pqxdh/ - Post-Quantum X3DH
 *
 * @example Basic usage with DefaultSignalProtocolClient (recommended)
 * ```typescript
 * import { DefaultSignalProtocolClient } from '../../index';
 *
 * const client = await DefaultSignalProtocolClient.create('user-123', { storage });
 * const encrypted = await client.encryptMessage(sessionId, 'Hello!');
 * ```
 *
 * @example Direct protocol manager usage (advanced)
 * ```typescript
 * import { DefaultSignalProtocolManager } from './';
 *
 * const manager = new DefaultSignalProtocolManager(storage);
 * await manager.initialize();
 * await manager.generatePreKeyBundle(userId);
 * await manager.startSession(sessionId, remoteAddress, bundle, localUserId);
 * const ciphertext = await manager.encrypt(sessionId, 'Hello!');
 * ```
 */

import { assertRetainedIdentity, type RetainedIdentities } from './retained-identity';
import {
  assertTrustedForSending,
  buildInitiatorSession,
  commitInitiatorSession,
  logSessionEstablished,
  type InitiatorHandshakeContext,
} from './initiator-handshake';
import {
  performX3DHResponder,
  type ResponderHandshakeContext,
} from './responder-handshake';
import { defaultSignalProtocolLogger, type Logger } from '../../logger';
import type { Ciphertext, IdentityKeyPair, PreKeyBundle, PublicKey, EcSignedPreKey } from '../../keys';

import type {
  SignalProtocolLocalStore,
  SignalProtocolManager,
  PreKeyMessage,
  SessionState,
  SessionRecord,
} from '../../types';

import type { Base64 } from '../../types/utils';
import { EncryptionError, EncryptionErrorCode } from '../../types';

import { DEFAULT_RATCHET_CONFIG } from '../protocol/double-ratchet';
import { ProtocolAddress } from '../../types/address';
import type { ProtocolStrategyConfig } from '../../types';
import type { ReceiveWorkSeed } from '../../types/api';
import { MAX_UNACKNOWLEDGED_SESSION_AGE_MS } from '../../types/protocol-config';

// DEFAULT_DEVICE_ID removed - device IDs must be explicitly provided
import * as CryptoUtils from '../crypto';


import type {
  DoubleRatchetConfig,
  DoubleRatchetState,
  RatchetKeyPair,
} from '../protocol/double-ratchet';
import { cleanupExpiredKeys as moduleCleanupExpiredKeys } from '../protocol/double-ratchet';
import type { IdentityType } from '../../keys/types';
import {
  generateIdentityKeyPair,
  generateEcSignedPreKey,
  generateKyberLastResortPreKey,
} from '../../keys';

import { SessionCipher } from '../session';

import { sessionLockFor, sessionLockKey, type RecordLock } from '../session/record-locks';
import { SessionTrust, type DeferredOwnCommit } from '../session/session-trust';
import { commitUnlessWiped, isSessionWiped, wipeEpoch } from '../session/wipe-epoch';
import { isRetryableError } from '../../utils/retry';
import { type UntrustedIdentityObserver } from '../session/untrusted-identity';


/** @internal Invoke only the existing-identity initialization at this owner. */
export function initializeManagerFromRetainedIdentities(
  manager: DefaultSignalProtocolManager,
  types: readonly IdentityType[],
  identities: RetainedIdentities,
): Promise<void> {
  return initializeRetainedManager(manager, types, identities);
}
let initializeRetainedManager: (
  manager: DefaultSignalProtocolManager,
  types: readonly IdentityType[],
  identities: RetainedIdentities,
) => Promise<void>;

/**
 * @internal A session to replace with a new session from a bundle, but only
 * while the current session of the address still has this base key and has
 * received no message.
 */
export interface UnacknowledgedSessionReplacement {
  address: ProtocolAddress;
  bundle: PreKeyBundle;
  baseKey: string;
  identityType?: IdentityType;
}

/**
 * @internal An address whose session a replacement replaced, and the base key
 * of the session that its commit stored.
 */
export interface ReplacedSession {
  address: ProtocolAddress;
  baseKey: Base64;
}

/**
 * The retries of a session lock wait for each key in one session
 * replacement, as `establishSession` gives one session start.
 */
const SESSION_LOCK_RETRIES = 2;

/** A replacement and its new session, or the failure of its build. */
interface SessionReplacementBuild {
  replacement: UnacknowledgedSessionReplacement;
  outcome: { state: SessionState } | { failure: unknown };
}

/** True when the current session of `record` has `baseKey` and has received no message. */
function isUnacknowledgedSession(
  record: SessionRecord | null | undefined,
  baseKey: string
): record is SessionRecord {
  const current = record?.currentSession;
  return current?.baseKey === baseKey && current.hasReceivedMessage === false;
}

/**
 * True when the current session of `record` has `baseKey`, has received no
 * message, and is older than the age limit by the clock at the time of the
 * call. The age test is the one that refuses the session for a send.
 */
function isExpiredUnacknowledgedSession(
  record: SessionRecord | null | undefined,
  baseKey: string
): record is SessionRecord {
  return (
    isUnacknowledgedSession(record, baseKey) &&
    Date.now() - record.currentSession!.createdAt > MAX_UNACKNOWLEDGED_SESSION_AGE_MS
  );
}

/**
 * Signal Protocol Manager implementation
 *
 * Provides the core Signal Protocol functionality including:
 * - Identity key generation and management
 * - Prekey bundle generation (signed + one-time + Kyber)
 * - PQXDH key agreement for session establishment
 * - Double Ratchet encryption/decryption with forward secrecy
 * - Key rotation (weekly for signed prekeys)
 * - Message key cleanup (per spec section 8.4)
 *
 * This class implements {@link SignalProtocolManager} and is typically used
 * internally by {@link DefaultSignalProtocolClient}. Direct usage is for advanced scenarios.
 *
 * @implements {SignalProtocolManager}
 *
 * @example Dependency injection for custom composition
 * ```typescript
 * const store = new InMemorySignalProtocolStore();
 * const manager = new DefaultSignalProtocolManager(store);
 * await manager.initialize();
 * ```
 *
 * @see DefaultSignalProtocolClient - High-level API for most use cases
 * @see SignalProtocolManager - Interface definition
 */
export class DefaultSignalProtocolManager implements SignalProtocolManager {
  static #retainedInitializer = (initializeRetainedManager = (manager, types, identities) =>
    manager.#initializeOwned(types, identities));

  private keyStorage: SignalProtocolLocalStore;
  private initialized = false;
  private readonly logger: Required<Logger>;

  /** Protocol strategy configuration for PQXDH and SPQR. */
  private readonly protocolStrategy?: ProtocolStrategyConfig;

  /** Skip limit for the SessionCipher. Undefined keeps the cipher default. */
  private readonly maxSkip?: number;

  /**
   * Local user's ID, set during generatePreKeyBundle or initialization.
   * Used to create ProtocolAddress for session establishment as responder.
   */
  private localUserId: string | null = null;

  /**
   * Local device ID, set during generatePreKeyBundle.
   * Used to create ProtocolAddress for session establishment as responder.
   */
  private localDeviceId: number | null = null;

  /**
   * Session lock for concurrent safety
   *
   * Prevents race conditions when multiple encrypt/decrypt operations
   * happen concurrently on the same session. Uses per-session locks
   * so different conversations do not block each other. The storage object
   * keys the lock, so the SESAME manager and the store sweeps over the same
   * storage share it. A store with a `storeIdentity` shares it with the
   * other contexts of the origin through a Web Lock.
   */
  private readonly lock: RecordLock;

  /**
   * SessionCipher handles encrypt/decrypt operations.
   * Lazily initialized on first use.
   */
  private sessionCipher: SessionCipher | null = null;

  /** Hears of each identity that the trust gate refuses. */
  private readonly onUntrustedIdentity?: UntrustedIdentityObserver;

  /**
   * The trust decision for remote identities. An own device is trusted only
   * with the local identity.
   */
  private readonly trust: SessionTrust;

  /**
   * Create a new DefaultSignalProtocolManager instance
   *
   * @param storage - Local protocol storage implementation.
   * @param protocolStrategy - Optional protocol strategy for PQXDH/SPQR behavior.
   * @param logger - Logger for protocol diagnostics.
   * @param maxSkip - Maximum message keys that the SessionCipher skips in one
   *   receiving chain. Undefined keeps the cipher default of 25000.
   * @param options.onUntrustedIdentity - Hears of each identity that the trust
   *   gate of the manager or of its SessionCipher refuses.
   */
  constructor(
    storage: SignalProtocolLocalStore,
    protocolStrategy?: ProtocolStrategyConfig,
    logger: Required<Logger> = defaultSignalProtocolLogger,
    maxSkip?: number,
    options: { onUntrustedIdentity?: UntrustedIdentityObserver } = {}
  ) {
    this.logger = logger;
    this.keyStorage = storage;
    this.protocolStrategy = protocolStrategy;
    this.maxSkip = maxSkip;
    this.onUntrustedIdentity = options.onUntrustedIdentity;
    this.lock = sessionLockFor(storage);
    this.trust = new SessionTrust(storage, () => this.localUserId);
  }

  /**
   * Get or create the SessionCipher instance.
   * SessionCipher is lazily initialized to allow manager setup first.
   */
  private getSessionCipher(): SessionCipher {
    if (!this.sessionCipher) {
      this.sessionCipher = new SessionCipher(
        this.keyStorage,
        this.establishSessionFromPreKeyMessage.bind(this),
        this.lock,
        {
          protocolStrategy: this.protocolStrategy,
          maxSkip: this.maxSkip,
          trust: this.trust,
          onUntrustedIdentity: this.onUntrustedIdentity,
        },
        this.logger
      );
    }
    return this.sessionCipher;
  }

  /**
   * Callback for SessionCipher to establish a session from a PreKeyMessage.
   * This method is called when decrypt() receives a PreKeyMessage and no session exists.
   *
   * Note: Updated to use ProtocolAddress per session identification architecture changes.
   */
  private async establishSessionFromPreKeyMessage(
    remoteAddress: ProtocolAddress,
    prekeyMessage: PreKeyMessage
  ): Promise<SessionState> {
    return this.performX3DHResponder(remoteAddress, prekeyMessage);
  }

  // ============================================================================
  // Double Ratchet State Adapters (SessionState ↔ DoubleRatchetState)
  // ============================================================================

  /**
   * Extract Double Ratchet state from SessionState for delegation to module.
   *
   * This allows manager.ts to delegate ratchet operations to the double-ratchet
   * module while keeping the full SessionState structure for other purposes.
   *
   * @throws Error if session is not initialized (DHs or DHr is null)
   */
  private extractRatchetState(session: SessionState): DoubleRatchetState {
    // Validate session has been fully initialized with DH keys and chain keys.
    // For lazy initialization (responder), this should only be called AFTER
    // the first DHRatchet step has completed and set all keys.
    if (!session.DHs) {
      throw new Error('Cannot extract ratchet state: DHs is null (session not initialized)');
    }
    if (!session.DHr) {
      throw new Error('Cannot extract ratchet state: DHr is undefined (lazy init not complete)');
    }
    if (!session.CKs || !session.CKr) {
      throw new Error(
        'Cannot extract ratchet state: Chain keys undefined (lazy init not complete)'
      );
    }

    return {
      DHs: session.DHs as RatchetKeyPair,
      DHr: session.DHr,
      RK: session.RK,
      CKs: session.CKs,
      CKr: session.CKr,
      Ns: session.Ns,
      Nr: session.Nr,
      PN: session.PN,
      receiverChains: session.receiverChains ?? [],
      processedChains: session.processedChains,
    };
  }

  // ============================================================================
  // Initialization
  // ============================================================================

  /**
   * Initialize identity keys on first launch
   *
   * This method should:
   * 1. Check if identity key already exists
   * 2. If not, generate a new identity key pair
   * 3. Store private key in SecureStore
   * 4. Upload public key to Convex
   *
   */
  async initialize(identityTypes: readonly IdentityType[] = ['aci', 'pni']): Promise<void> {
    return this.#initializeOwned(identityTypes);
  }

  async #initializeOwned(
    identityTypes: readonly IdentityType[],
    retained?: RetainedIdentities,
  ): Promise<void> {
    try {
      // Ordinary startup generates missing keys. Retained startup only checks them.
      for (const type of identityTypes) {
        if (retained) await assertRetainedIdentity(this.keyStorage, type, retained);
        else await this.initializeIdentity(type);
      }

      this.initialized = true;
      this.logger.breadcrumb(
        `Signal Protocol initialized successfully (${identityTypes.join(' + ').toUpperCase()})`,
        { category: 'E2EE', level: 'info' }
      );
    } catch (error) {
      if (retained) throw error;
      throw new EncryptionError(
        'Failed to initialize Signal Protocol',
        EncryptionErrorCode.INITIALIZATION_FAILED,
        { originalError: error as Error }
      );
    }
  }

  /**
   * Initialize identity key for a specific identity type (ACI or PNI).
   *
   * Generates and stores an identity key pair if one does not already exist
   * for the given identity type.
   *
   * @param identityType - 'aci' (account) or 'pni' (phone number)
   */
  private async initializeIdentity(identityType: IdentityType): Promise<void> {
    const hasKey = await this.keyStorage.hasIdentityKey(identityType);
    if (hasKey) {
      return;
    }

    // Generate identity key using Signal Protocol (P-256 ECDH + ECDSA)
    const identityKeyPair = await this.generateIdentityKey();

    // Store identity key for this identity type
    await this.keyStorage.storeIdentityKey(identityKeyPair, identityType);

    this.logger.breadcrumb(`Identity key generated for ${identityType}`, {
      category: 'E2EE',
      level: 'info',
      data: { identityType },
    });
  }

  /**
   * Set local user and device identity.
   *
   * This must be called before any session operations (encrypt/decrypt).
   * It is normally called by generatePreKeyBundle, but can be called directly
   * when keys already exist and do not need regeneration.
   *
   * @param userId - User ID for this client
   * @param deviceId - Device ID (1 for primary, 2-5 for linked devices)
   */
  setLocalIdentity(userId: string, deviceId: number): void {
    this.localUserId = userId;
    this.localDeviceId = deviceId;
  }

  /**
   * Generate and upload prekey bundle
   *
   * This method should:
   * 1. Generate signed prekey (rotates weekly)
   * 2. Generate 100 one-time prekeys
   * 3. Sign the signed prekey with identity key
   * 4. Store private keys in SecureStore
   * 5. Upload public keys to Convex
   *
   */
  async generatePreKeyBundle(
    userId: string,
    deviceId: number,
    identityType: IdentityType = 'aci'
  ): Promise<void> {
    try {
      if (!this.initialized) {
        await this.initialize();
      }

      // Set local identity for session establishment
      this.setLocalIdentity(userId, deviceId);

      // Get identity key for signing (for the specified identity type)
      const identityKey = await this.keyStorage.getIdentityKey(identityType);
      if (!identityKey) {
        throw new Error(`Identity key not found for ${identityType}`);
      }

      // Generate EC signed prekey using Signal Protocol
      const signedPreKey = await this.generateEcSignedPreKey(identityType);

      // Store EC signed prekey
      await this.keyStorage.storeEcSignedPreKey(signedPreKey, identityType);

      // Generate Kyber last-resort prekey when missing.
      // Direct local session establishment expects PQXDH material to be
      // available unless the caller explicitly removes it.
      const existingKyberPreKey = await this.keyStorage.getKyberPreKey(identityType);
      if (!existingKyberPreKey) {
        const kyberPreKey = await generateKyberLastResortPreKey(identityKey, 1);
        await this.keyStorage.storeKyberPreKey(kyberPreKey, identityType);
      }

      // One-time prekeys are generated exclusively by the sync/replenishment
      // path. Local session setup creates only a signed prekey and last-resort
      // KEM prekey.

      this.logger.breadcrumb('Prekey bundle generated', {
        category: 'E2EE',
        level: 'info',
        data: { userId, identityType },
      });
      // NOTE: Prekey upload is handled at the DefaultSignalProtocolClient layer via ConvexBackendAdapter
      // This low-level method only generates keys. The upload happens in the higher layer
    } catch (error) {
      throw new EncryptionError(
        'Failed to generate prekey bundle',
        EncryptionErrorCode.INITIALIZATION_FAILED,
        { originalError: error as Error }
      );
    }
  }

  /**
   * Start a new session with a partner using PQXDH
   *
   * PQXDH provides mutual authentication and forward secrecy. It performs 3-4
   * ECDH operations, adds one ML-KEM-1024 encapsulation, and combines the
   * secrets using HKDF. A bundle without ML-KEM prekeys is refused.
   *
   * Steps:
   * 1. Verify signed prekey signature
   * 2. Perform the ECDH operations (3-4 DH operations)
   * 3. Add the ML-KEM-1024 shared secret (PQXDH)
   * 4. Derive initial root key and chain keys using HKDF
   * 5. Initialize Double Ratchet state
   * 6. Store session in SecureStore
   *
   * CONCURRENT SAFETY: Protected by per-session lock to prevent race conditions
   * during session initialization.
   */
  async startSession(
    remoteAddress: ProtocolAddress,
    prekeyBundle: PreKeyBundle,
    recipientIdentityType: IdentityType = 'aci'
  ): Promise<void> {
    await this.startSessionForBaseKey(remoteAddress, prekeyBundle, recipientIdentityType);
  }

  /**
   * Start a session as `startSession` does, and return the base key of the
   * session that the start committed. A later writer can replace that
   * session after the release of the session lock, so a caller names the
   * started session by this key, not by a read of the store.
   *
   * A wipe of the store after the start began refuses the commit. The start
   * then stores nothing and returns undefined, as for a session that a
   * writer removed before the caller registered it.
   *
   * @internal
   */
  async startSessionForBaseKey(
    remoteAddress: ProtocolAddress,
    prekeyBundle: PreKeyBundle,
    recipientIdentityType: IdentityType = 'aci'
  ): Promise<Base64 | undefined> {
    try {
      // Take the lock for this session, so session creation is atomic
      const { baseKey, deferred } = await this.lock.acquire(sessionLockKey(remoteAddress), () =>
        this.runSessionStart(remoteAddress, async () => {
          const epoch = wipeEpoch(this.keyStorage);
          const sessionState = await this.buildInitiatorSession(
            remoteAddress,
            prekeyBundle,
            recipientIdentityType
          );
          return await this.commitInitiatorSession(
            remoteAddress,
            prekeyBundle,
            recipientIdentityType,
            sessionState,
            epoch
          );
        })
      );
      await this.completeDeferredStarts(deferred === null ? [] : [deferred]);
      return baseKey;
    } catch (error) {
      if (isSessionWiped(error)) return undefined;
      throw error;
    }
  }

  /**
   * @internal Replace unacknowledged sessions, all or none. The send uses it
   * for the sessions that Sesame refuses for their age (SESAME §4.2,
   * MAXSEND).
   *
   * 1. Build each new session from its bundle, outside the locks. Directly
   *    before each build, read the record with no lock and skip a session
   *    that is already acknowledged or replaced, as the send did before the
   *    locked step. This read does not test the age: step 3 tests it. A
   *    failed read skips nothing: step 3 decides. A bundle check, a key
   *    agreement, or a trust decision that fails is kept, not thrown.
   * 2. Take the session lock of each address, in key order. The receive path
   *    stores an acknowledgment under the same lock. A wait for a lock that is
   *    longer than its limit releases the locks that this call holds, and the
   *    call tries again with the same builds. Each address has its own two
   *    retries, as `establishSession` gives each session start, and no
   *    address uses a retry of a different address.
   * 3. Read each record one time, in input order. Keep each replacement whose
   *    current session still has its base key, has received no message, and
   *    is older than the age limit by the clock at this read.
   *    Drop the others: they change nothing, also when their build failed.
   *    Throw the build failure of the first kept replacement in input order.
   * 4. Ask the trust decision again for each kept replacement, then commit
   *    each one as `startSession` does, from the record of step 3. A commit
   *    with an own device that must repair a stale own pin is deferred. The
   *    deferred commits complete together after the release of the locks.
   *
   * No write occurs before step 4, and no record read occurs after the first
   * write. A store write or a trust commit that fails after an earlier
   * commit leaves the earlier commits in place.
   *
   * @returns The addresses whose sessions were replaced.
   * @throws {EncryptionError} The first build, trust, or commit failure of a
   *   kept replacement.
   */
  async replaceUnacknowledgedSessions(
    replacements: readonly UnacknowledgedSessionReplacement[]
  ): Promise<ProtocolAddress[]> {
    const replaced = await this.replaceUnacknowledgedSessionsForBaseKeys(replacements);
    return replaced.map(({ address }) => address);
  }

  /**
   * Replace unacknowledged sessions as `replaceUnacknowledgedSessions` does,
   * and return each replaced address with the base key of the session that
   * its commit stored. A later writer can replace that session after the
   * release of the session locks, so a caller names each replaced session by
   * this key, not by a read of the store.
   *
   * @internal
   */
  async replaceUnacknowledgedSessionsForBaseKeys(
    replacements: readonly UnacknowledgedSessionReplacement[]
  ): Promise<ReplacedSession[]> {
    const keys = replacements.map(({ address }) => sessionLockKey(address));
    if (new Set(keys).size !== keys.length) {
      throw new EncryptionError(
        'A session replacement names one address two times',
        EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED
      );
    }
    const builds: SessionReplacementBuild[] = [];
    for (const replacement of replacements) {
      const { address, bundle, baseKey, identityType = 'aci' } = replacement;
      // A build can tell the untrusted-identity observer of a refusal, so a
      // session that is already acknowledged or replaced gets no build.
      if (await this.isReplacedOrAcknowledged(address, baseKey)) continue;
      try {
        const state = await this.runSessionStart(address, () =>
          this.buildInitiatorSession(address, bundle, identityType)
        );
        builds.push({ replacement, outcome: { state } });
      } catch (failure) {
        builds.push({ replacement, outcome: { failure } });
      }
    }
    // One lock order for every caller that takes more than one session lock.
    const lockKeys = builds.map(({ replacement }) => sessionLockKey(replacement.address)).sort();
    const { replaced, deferred } = await this.withSessionLockRetries(lockKeys, () =>
      this.commitSessionReplacements(builds)
    );
    await this.completeDeferredStarts(deferred);
    return replaced;
  }

  /**
   * True when the current session of `address` no longer has `baseKey` or has
   * received a message. The read takes no lock and does not test the age:
   * the locked read tests it. A failed read gives false, so the locked read
   * decides.
   */
  private async isReplacedOrAcknowledged(address: ProtocolAddress, baseKey: string): Promise<boolean> {
    try {
      return !isUnacknowledgedSession(await this.keyStorage.getSessionRecord(address), baseKey);
    } catch {
      return false;
    }
  }

  /**
   * Run `operation` under the session lock of each key, taken in list order.
   * A lock wait that rejects before its operation runs releases the locks
   * that this call holds, and after a backoff the call tries again.
   *
   * Each key has its own retries and backoff, as `establishSession` gives
   * each session start: 2 retries, after 1 s and then 2 s or less. The call
   * ends at the third wait of one key that rejects, so it makes at most
   * 2 tries for each key and 1 more. A try requests the lock of each key up
   * to the key that rejects, and each request waits at most the lock limit.
   */
  private async withSessionLockRetries<T>(
    keys: readonly string[],
    operation: () => Promise<T>
  ): Promise<T> {
    const retries = new Map<string, number>();
    for (;;) {
      const lockWaits = new WeakMap<object, string>();
      try {
        return await this.withSessionLocks(keys, operation, lockWaits);
      } catch (error) {
        const key = typeof error === 'object' && error !== null ? lockWaits.get(error) : undefined;
        if (key === undefined || !(error instanceof Error) || !isRetryableError(error)) throw error;
        const retry = retries.get(key) ?? 0;
        if (retry === SESSION_LOCK_RETRIES) throw error;
        retries.set(key, retry + 1);
        // The backoff of `withRetry` with a base delay of 1 s: 1 s, then 2 s,
        // each less up to 25% of jitter.
        const delay = Math.floor(1000 * 2 ** retry * (1 - Math.random() * 0.25));
        await new Promise((resolve) => setTimeout(resolve, delay));
      }
    }
  }

  /** Steps 3 and 4 of `replaceUnacknowledgedSessions`, under the session locks. */
  private async commitSessionReplacements(
    builds: readonly SessionReplacementBuild[]
  ): Promise<{ replaced: ReplacedSession[]; deferred: DeferredOwnCommit[] }> {
    const epoch = wipeEpoch(this.keyStorage);
    const kept: { replacement: UnacknowledgedSessionReplacement; state: SessionState; record: SessionRecord }[] =
      [];
    for (const { replacement, outcome } of builds) {
      const record = await this.keyStorage.getSessionRecord(replacement.address);
      if (!isExpiredUnacknowledgedSession(record, replacement.baseKey)) continue;
      if ('failure' in outcome) throw outcome.failure;
      kept.push({ replacement, state: outcome.state, record });
    }
    for (const { replacement } of kept) {
      const { address, bundle, identityType = 'aci' } = replacement;
      await this.runSessionStart(address, () =>
        this.assertTrustedForSending(address, bundle.identity, identityType)
      );
    }
    const replaced: ReplacedSession[] = [];
    const deferred: DeferredOwnCommit[] = [];
    for (const { replacement, state, record } of kept) {
      const { address, bundle, identityType = 'aci' } = replacement;
      const committed = await this.runSessionStart(address, () =>
        this.commitInitiatorSession(address, bundle, identityType, state, epoch, record)
      );
      replaced.push({ address, baseKey: committed.baseKey });
      if (committed.deferred !== null) deferred.push(committed.deferred);
    }
    return { replaced, deferred };
  }

  /**
   * Complete the session start commits that `SessionTrust.commit` deferred,
   * after the release of the session locks. The caller holds no session
   * lock. An EncryptionError rejects unchanged; a store error becomes
   * KEY_STORAGE_ERROR, as in `commitInitiatorSession`.
   */
  private async completeDeferredStarts(deferred: readonly DeferredOwnCommit[]): Promise<void> {
    const first = deferred[0];
    if (first === undefined) return;
    const { address } = first.commit;
    await this.runSessionStart(address, async () => {
      try {
        await this.trust.completeDeferred(deferred);
      } catch (storageError) {
        if (storageError instanceof EncryptionError) throw storageError;
        throw new EncryptionError(
          `Failed to persist session trust for ${ProtocolAddress.toString(address)}`,
          EncryptionErrorCode.KEY_STORAGE_ERROR,
          { originalError: storageError as Error }
        );
      }
    });
    for (const { commit } of deferred) {
      this.logSessionEstablished(ProtocolAddress.toString(commit.address));
    }
  }

  /**
   * Run `operation` under the session lock of each key, taken in list order.
   * The error of a lock wait, which rejects before its operation runs, is
   * added to `lockWaits` with the key of the lock.
   */
  private async withSessionLocks<T>(
    keys: readonly string[],
    operation: () => Promise<T>,
    lockWaits: WeakMap<object, string>
  ): Promise<T> {
    const [first, ...rest] = keys;
    if (first === undefined) return await operation();
    let held = false;
    try {
      return await this.lock.acquire(first, () => {
        held = true;
        return this.withSessionLocks(rest, operation, lockWaits);
      });
    } catch (error) {
      if (!held && typeof error === 'object' && error !== null) lockWaits.set(error, first);
      throw error;
    }
  }

  /**
   * Run one step of a session start. A failure is logged and is given as an
   * EncryptionError; another error becomes INVALID_PREKEY_BUNDLE.
   */
  private async runSessionStart<T>(
    remoteAddress: ProtocolAddress,
    step: () => Promise<T>
  ): Promise<T> {
    const sessionId = ProtocolAddress.toString(remoteAddress);
    try {
      return await step();
    } catch (error) {
      this.logger.error('Session establishment failed', error, {
        category: 'E2EE',
        data: { sessionId },
      });
      if (error instanceof EncryptionError) {
        throw error;
      }
      throw new EncryptionError(
        `Failed to start session for ${ProtocolAddress.toString(remoteAddress)}`,
        EncryptionErrorCode.INVALID_PREKEY_BUNDLE,
        { originalError: error as Error }
      );
    }
  }

  private initiatorHandshakeContext(): InitiatorHandshakeContext {
    return {
      keyStorage: this.keyStorage,
      logger: this.logger,
      localUserId: this.localUserId,
      localDeviceId: this.localDeviceId,
      protocolStrategy: this.protocolStrategy,
      trust: this.trust,
      onUntrustedIdentity: this.onUntrustedIdentity,
      ensureInitialized: async () => {
        if (!this.initialized) await this.initialize();
      },
    };
  }

  private responderHandshakeContext(): ResponderHandshakeContext {
    return {
      keyStorage: this.keyStorage,
      logger: this.logger,
      localUserId: this.localUserId,
      localDeviceId: this.localDeviceId,
      protocolStrategy: this.protocolStrategy,
    };
  }

  private async buildInitiatorSession(
    remoteAddress: ProtocolAddress,
    prekeyBundle: PreKeyBundle,
    recipientIdentityType: IdentityType
  ): Promise<SessionState> {
    return buildInitiatorSession(
      this.initiatorHandshakeContext(),
      remoteAddress,
      prekeyBundle,
      recipientIdentityType
    );
  }

  private async commitInitiatorSession(
    remoteAddress: ProtocolAddress,
    prekeyBundle: PreKeyBundle,
    recipientIdentityType: IdentityType,
    sessionState: SessionState,
    epoch: number,
    storedRecord?: SessionRecord
  ): Promise<{ baseKey: Base64; deferred: DeferredOwnCommit | null }> {
    return commitInitiatorSession(
      this.initiatorHandshakeContext(),
      remoteAddress,
      prekeyBundle,
      recipientIdentityType,
      sessionState,
      epoch,
      storedRecord
    );
  }

  private logSessionEstablished(sessionId: string): void {
    logSessionEstablished(this.initiatorHandshakeContext(), sessionId);
  }

  private async assertTrustedForSending(
    remoteAddress: ProtocolAddress,
    identity: PreKeyBundle['identity'],
    identityType: IdentityType
  ): Promise<void> {
    return assertTrustedForSending(
      this.initiatorHandshakeContext(),
      remoteAddress,
      identity,
      identityType
    );
  }

  private async performX3DHResponder(
    remoteAddress: ProtocolAddress,
    prekeyMessage: PreKeyMessage
  ): Promise<SessionState> {
    return performX3DHResponder(this.responderHandshakeContext(), remoteAddress, prekeyMessage);
  }

  /**
   * Clean up expired message keys from receiverChains
   *
   * Signal Protocol Section 8.4:
   *
   * > "To avoid excessive storage, parties SHOULD delete keys for messages
   * > that have been received or that have been skipped for too long.
   * > A recommended policy is to delete message keys more than one week old."
   *
   * @param session Session state to clean
   * @param config Double Ratchet configuration with maxMessageKeyAge
   */
  private cleanupExpiredMessageKeys(
    session: SessionState,
    config: DoubleRatchetConfig = DEFAULT_RATCHET_CONFIG
  ): void {
    // Cannot extract ratchet state if session not fully initialized
    if (!session.DHs || !session.DHr) {
      return; // Skip cleanup for uninitialized sessions
    }

    // Extract ratchet state for delegation
    const ratchetState = this.extractRatchetState(session);

    // Delegate to module (handles secure zeroing and deletion)
    moduleCleanupExpiredKeys(
      ratchetState,
      {
        maxSkippedMessages: config.maxSkippedMessages,
        maxMessageKeysStored: config.maxMessageKeysStored,
        maxMessageKeyAge: config.maxMessageKeyAge,
      },
      this.logger
    );

    // Apply updated receiverChains and processedChains back to session
    session.receiverChains = ratchetState.receiverChains;
    session.processedChains = ratchetState.processedChains;
  }

  // NOTE: shouldRefreshKyber() and refreshKyberKeys() removed - superseded by Triple Ratchet
  // Triple Ratchet (Section 6) provides complete SPQR with automatic Kyber refresh.

  /**
   * Encrypt a message using Full Double Ratchet
   *
   * Delegates to SessionCipher for the actual encryption.
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param plaintext - Message to encrypt
   * @see Signal Protocol Specification Section 3.4 - The Double Ratchet - RatchetEncrypt
   */
  async encrypt(remoteAddress: ProtocolAddress, plaintext: string, metadataOut?: { ratchetKey?: string }): Promise<Ciphertext> {
    return this.getSessionCipher().encrypt(remoteAddress, plaintext, metadataOut);
  }

  /**
   * Decrypt a message using Full Double Ratchet
   *
   * Delegates to SessionCipher for the actual decryption.
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @param ciphertext - Message to decrypt
   * @see Signal Protocol Specification Section 3.5 - The Double Ratchet - RatchetDecrypt
   */
  async decrypt(
    remoteAddress: ProtocolAddress,
    ciphertext: Ciphertext,
    receiveWork?: ReceiveWorkSeed
  ): Promise<string> {
    return this.getSessionCipher().decrypt(remoteAddress, ciphertext, receiveWork);
  }

  /**
   * Check if session exists for session
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @returns true if session exists, false otherwise
   */
  async hasSession(remoteAddress: ProtocolAddress): Promise<boolean> {
    const record = await this.keyStorage.getSessionRecord(remoteAddress);
    return record?.currentSession !== null && record?.currentSession !== undefined;
  }

  /**
   * Get the session record for a remote address.
   *
   * Used by SESAME to sync sessions after PreKeyMessage decryption.
   * Per SESAME specification, after the responder decrypts a PreKeyMessage,
   * the session needs to be synced from KeyStorage to DeviceRecord.
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   * @returns The session record, or null if no session exists
   */
  async getSession(remoteAddress: ProtocolAddress): Promise<SessionRecord | null> {
    return this.keyStorage.getSessionRecord(remoteAddress);
  }

  /**
   * Rotate EC signed prekey (LOCAL STORAGE ONLY)
   *
   * Per Signal Protocol architecture, the protocol layer handles local key
   * generation and storage. Server synchronization is handled at the
   * application layer via DefaultSignalProtocolClient.rotatePreKeys().
   *
   * This method (local only):
   * 1. Generates new EC signed prekey
   * 2. Signs with identity key
   * 3. Stores locally (replaces previous)
   *
   * Full lifecycle (handled by DefaultSignalProtocolClient):
   * 4. Upload new prekey to server
   * 5. Mark old prekey as deprecated (grace period for in-flight messages)
   * 6. Delete deprecated prekeys after ~1 week
   *
   * @param userId - User ID for logging purposes
   *
   * @see DefaultSignalProtocolClient.rotatePreKeys() for full rotation with server sync
   * @see https://signal.org/docs/specifications/x3dh/#publishing-keys
   */
  async rotateEcSignedPreKey(userId: string, identityType: IdentityType = 'aci'): Promise<void> {
    try {
      // Get identity key for signing (for the specified identity type)
      const identityKey = await this.keyStorage.getIdentityKey(identityType);
      if (!identityKey) {
        throw new Error(`Identity key not found (${identityType})`);
      }

      // Generate new EC signed prekey
      const newSignedPreKey = await this.generateEcSignedPreKey(identityType);

      // Store new EC signed prekey locally (server upload handled by DefaultSignalProtocolClient)
      await this.keyStorage.storeEcSignedPreKey(newSignedPreKey, identityType);

      this.logger.breadcrumb('EC signed prekey rotated (local)', {
        category: 'E2EE',
        level: 'info',
        data: { userId, identityType, operation: 'key_rotation' },
      });
    } catch (error) {
      throw new EncryptionError(
        'Failed to rotate EC signed prekey',
        EncryptionErrorCode.KEY_STORAGE_ERROR,
        { originalError: error as Error }
      );
    }
  }

  /**
   * Rotate Kyber prekey (LOCAL STORAGE ONLY)
   *
   * Per Signal Protocol architecture, the protocol layer handles local key
   * generation and storage. Server synchronization is handled at the
   * application layer via DefaultSignalProtocolClient.rotatePreKeys().
   *
   * This method (local only):
   * 1. Generates new Kyber-1024 keypair
   * 2. Signs with identity key
   * 3. Stores locally (replaces previous)
   *
   * Full lifecycle (handled by DefaultSignalProtocolClient):
   * 4. Upload new Kyber prekey to server
   * 5. Mark old Kyber prekey as deprecated (grace period for in-flight messages)
   * 6. Delete deprecated Kyber prekeys after ~1 week
   *
   * Uses incrementing key IDs to enable mismatch detection during rotation.
   *
   * @param userId - User ID for logging purposes
   *
   * @see DefaultSignalProtocolClient.rotatePreKeys() for full rotation with server sync
   * @see https://signal.org/docs/specifications/pqxdh/#key-rotation
   */
  async rotateKyberPreKey(userId: string, identityType: IdentityType = 'aci'): Promise<void> {
    try {
      // Get identity key for signing (for the specified identity type)
      const identityKey = await this.keyStorage.getIdentityKey(identityType);
      if (!identityKey) {
        throw new Error(`Identity key not found (${identityType})`);
      }

      // Get current Kyber prekey's ID and increment for the new one
      // The new ID stays unique, so key rotation can detect a mismatch
      const currentKyber = await this.keyStorage.getKyberPreKey(identityType);
      const nextKeyId = (currentKyber?.keyId ?? 0) + 1;

      const newKyberPreKey = await generateKyberLastResortPreKey(identityKey, nextKeyId);

      // Store new Kyber prekey locally (server upload handled by DefaultSignalProtocolClient)
      await this.keyStorage.storeKyberPreKey(newKyberPreKey, identityType);

      this.logger.breadcrumb('Kyber prekey rotated (local)', {
        category: 'E2EE',
        level: 'info',
        data: { userId, identityType, operation: 'pqxdh_rotation' },
      });
    } catch (error) {
      throw new EncryptionError(
        'Failed to rotate Kyber prekey',
        EncryptionErrorCode.KEY_STORAGE_ERROR,
        { originalError: error as Error }
      );
    }
  }

  /**
   * Clean up expired message keys for a session
   *
   * Signal Protocol Section 8.4, Deletion of Old Skipped Message Keys:
   *
   * > "To avoid excessive storage, parties SHOULD delete keys for messages that
   * > have been received or that have been skipped for too long. A recommended
   * > policy is to delete message keys more than one week old."
   *
   * This method explicitly triggers cleanup of expired message keys.
   * Note: Cleanup also happens automatically during encrypt/decrypt operations.
   *
   * CONCURRENT SAFETY: The cleanup reads the session and writes it back under
   * the session lock, so it cannot write back a session that an encrypt or a
   * decrypt has replaced.
   *
   * @param remoteAddress - Remote party's protocol address (userId:deviceId)
   */
  async cleanupExpiredKeys(remoteAddress: ProtocolAddress): Promise<void> {
    const sessionId = ProtocolAddress.toString(remoteAddress);
    try {
      await this.lock.acquire(sessionLockKey(remoteAddress), async () => {
        const epoch = wipeEpoch(this.keyStorage);
        const record = await this.keyStorage.getSessionRecord(remoteAddress);
        // Work on a candidate copy so an in-memory adapter cannot observe partial
        // cleanup if validation or durable persistence fails.
        const candidateRecord = record ? CryptoUtils.cloneProtocolState(record) : null;
        const session = candidateRecord?.currentSession;
        if (!session) {
          // Session does not exist - nothing to clean up
          return;
        }

        // Run cleanup
        this.cleanupExpiredMessageKeys(session);

        // Save the cleaned session, preserving existing record fields. A wipe
        // after the read deleted the session, so the cleanup then has nothing
        // to save.
        try {
          await commitUnlessWiped(this.keyStorage, epoch, () =>
            this.keyStorage.storeSessionRecord(remoteAddress, {
              ...candidateRecord,
              currentSession: session,
            })
          );
        } catch (error) {
          if (isSessionWiped(error)) return;
          throw error;
        }

        this.logger.breadcrumb('Expired message keys cleaned up', {
          category: 'E2EE',
          data: { sessionId, operation: 'cleanup_expired_keys' },
        });
      });
    } catch (error) {
      throw new EncryptionError(
        'Failed to cleanup expired keys',
        EncryptionErrorCode.KEY_STORAGE_ERROR,
        { originalError: error as Error }
      );
    }
  }

  /**
   * Get identity public key
   */
  async getIdentityPublicKey(): Promise<PublicKey> {
    const identityKey = await this.keyStorage.getIdentityKey();
    if (!identityKey) {
      throw new EncryptionError('Identity key not found', EncryptionErrorCode.KEY_STORAGE_ERROR);
    }
    return identityKey.signingKey.publicKey;
  }

  // ========================================================================
  // KEY GENERATION
  // ========================================================================

  /**
   * Generate identity key pair with both DH and signing keys
   *
   * Signal Protocol needs:
   * - DH key (ECDH) for PQXDH key exchange (DH1 operation)
   * - Signing key (Ed25519) for signing prekeys
   *
   * @see https://signal.org/docs/specifications/x3dh/#keys - Identity key format (IKA, IKB)
   * @see https://signal.org/docs/specifications/x3dh/#publishing-keys - Identity key usage
   */
  private async generateIdentityKey(): Promise<IdentityKeyPair> {
    // Delegate to keys module
    return generateIdentityKeyPair();
  }

  /**
   * Generate EC signed prekey using ECDH, then sign it with identity signing key
   *
   * @see https://signal.org/docs/specifications/x3dh/#keys - Signed prekey format (SPK)
   * @see https://signal.org/docs/specifications/x3dh/#publishing-keys - Signed prekey generation and rotation
   */
  private async generateEcSignedPreKey(
    identityType: IdentityType = 'aci'
  ): Promise<EcSignedPreKey> {
    // Get identity key for signing (for the specified identity type)
    const identityKey = await this.keyStorage.getIdentityKey(identityType);
    if (!identityKey) {
      throw new Error(`Identity key not found for signing prekey (${identityType})`);
    }

    // Delegate to keys module
    return generateEcSignedPreKey(identityKey);
  }
}
// Singleton pattern removed - use direct instantiation (new DefaultSignalProtocolManager())
// or use DefaultSignalProtocolClient as the public API wrapper
