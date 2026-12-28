/**
 * Session Cipher - Signal Protocol Encrypt/Decrypt Operations
 *
 * @module session/cipher
 * @internal This module is INTERNAL. Use SignalProtocolClient for public encryption API.
 */

import { defaultSignalProtocolLogger, type Logger } from "../../logger";
import type { ProtocolStrategyConfig } from "../../types/protocol-config";
import type { Ciphertext } from "../../keys";
import {
  EncryptionError,
  type SignalProtocolLocalStore,
  type SessionState,
  type SessionRecord,
} from "../../types";
import { CURRENT_SESSION_RECORD_VERSION } from "../../types/session";
import type { UntrustedIdentityObserver } from "./untrusted-identity";
import type { ProtocolAddress } from "../../types/address";
import type { SessionEstablishmentCallback, SessionCipherConfig } from "./types";
import type { ReceiveWorkSeed } from "../../types/api";
import type { RecordLock } from "./record-locks";
import { SessionTrust, type DeferredOwnCommit } from "./session-trust";
import { encryptSessionMessage, type SessionCipherContext } from "./cipher-encrypt";
import { decryptSessionMessage } from "./cipher-decrypt";

export class SessionCipher {
  /**
   * Maximum number of message keys to skip in a single receiving chain.
   * The 25,000-key limit bounds adversarial key derivation and storage.
   */
  private static readonly DEFAULT_MAX_SKIP = 25000;

  /** Storage adapter for session state and keys */
  private readonly keyStorage: SignalProtocolLocalStore;
  private readonly logger: Required<Logger>;

  /** Callback to establish new sessions from PreKeyMessages */
  private readonly establishSession: SessionEstablishmentCallback;

  /** Per-session lock for concurrency safety */
  private readonly lock: RecordLock;

  /** Maximum message keys to skip in one chain (DoS protection) */
  private readonly maxSkip: number;

  /** Protocol strategy, carried for the SPQR per-message diagnostic hooks */
  private readonly protocolStrategy?: ProtocolStrategyConfig;

  /** The trust decision for the remote identity of a session */
  private readonly trust: SessionTrust;

  /** Hears of each identity that the trust gate refuses. */
  private readonly onUntrustedIdentity?: UntrustedIdentityObserver;

  /**
   * Create a new SessionCipher instance
   *
   * @param keyStorage - Storage adapter for session state, identity keys, prekeys
   * @param establishSession - Callback invoked when a PreKeyMessage is received
   *   and a new session needs to be established. The callback should perform
   *   PQXDH key agreement and return initialized session state.
   * @param lock - The session lock of the store, for per-session concurrency control.
   *   Sessions are locked by ID to prevent race conditions.
   * @param config - Optional configuration
   * @param config.maxSkip - Maximum message keys to skip (default: 25000).
   *   Higher values allow more out-of-order messages but increase memory/CPU.
   * @param config.protocolStrategy - Protocol strategy, for the SPQR
   *   per-message diagnostic hooks.
   * @param config.onUntrustedIdentity - Hears of each identity that the
   *   trust gate refuses.
   */
  constructor(
    keyStorage: SignalProtocolLocalStore,
    establishSession: SessionEstablishmentCallback,
    lock: RecordLock,
    config: SessionCipherConfig = {},
    logger: Required<Logger> = defaultSignalProtocolLogger
  ) {
    this.keyStorage = keyStorage;
    this.establishSession = establishSession;
    this.lock = lock;
    this.maxSkip = config.maxSkip ?? SessionCipher.DEFAULT_MAX_SKIP;
    this.protocolStrategy = config.protocolStrategy;
    this.trust = config.trust ?? new SessionTrust(keyStorage, () => null);
    this.onUntrustedIdentity = config.onUntrustedIdentity;
    this.logger = logger;
  }

  /**
   * Create a SessionRecord wrapper for storage
   */
  private wrapSession(session: SessionState): SessionRecord {
    return {
      currentSession: session,
      archivedSessions: {},
      version: CURRENT_SESSION_RECORD_VERSION,
    };
  }

  private markSessionAcknowledged(session: SessionState): void {
    session.hasReceivedMessage = true;
    session.unacknowledgedPreKeyMessage = false;
    delete session.kyberCiphertext;
    delete session.kemOneTimePreKeyCiphertext;
  }


  private cipherContext(): SessionCipherContext {
    return {
      keyStorage: this.keyStorage,
      logger: this.logger,
      establishSession: this.establishSession,
      lock: this.lock,
      maxSkip: this.maxSkip,
      protocolStrategy: this.protocolStrategy,
      trust: this.trust,
      onUntrustedIdentity: this.onUntrustedIdentity,
      wrapSession: (session) => this.wrapSession(session),
      markSessionAcknowledged: (session) => this.markSessionAcknowledged(session),
      completeDeferredCommit: (deferred, failure) => this.completeDeferredCommit(deferred, failure),
    };
  }

  async encrypt(
    remoteAddress: ProtocolAddress,
    plaintext: string,
    metadataOut?: { ratchetKey?: string }
  ): Promise<Ciphertext> {
    return encryptSessionMessage(this.cipherContext(), remoteAddress, plaintext, metadataOut);
  }

  /**
   * Complete a commit that `SessionTrust.commit` deferred, after the release
   * of the session lock. An EncryptionError rejects unchanged, and `failure`
   * gives the error for another rejection.
   */
  private async completeDeferredCommit(
    deferred: DeferredOwnCommit | null,
    failure: (error: Error) => EncryptionError
  ): Promise<void> {
    if (deferred === null) return;
    try {
      await this.trust.completeDeferred([deferred]);
    } catch (error) {
      if (error instanceof EncryptionError) throw error;
      throw failure(error as Error);
    }
  }

  async decrypt(
    remoteAddress: ProtocolAddress,
    ciphertext: Ciphertext,
    receiveWork?: ReceiveWorkSeed
  ): Promise<string> {
    return decryptSessionMessage(this.cipherContext(), remoteAddress, ciphertext, receiveWork);
  }
}
