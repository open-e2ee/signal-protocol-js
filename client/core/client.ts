/**
 * SignalProtocolClient - Complete Signal Protocol Client Implementation
 *
 * @layer 1 - API
 *
 * Facade delegating lifecycle, receipt/subscription control, linked-device sync
 * & send/receive, and group wiring to focused sibling modules under client/core/.
 */

import { establishMultiDeviceSessions } from '../../internal/sesame/device-registry';
import type { ClientCoreHost } from './client-host';
import * as ConstructorWiringOps from './constructor-wiring';
import * as LifecycleOps from './lifecycle';
import * as ReceiptControllerOps from './receipt-controller';
import * as LinkedDeviceSyncOps from './linked-device-sync';
import * as GroupWiringOps from './group-wiring';
import type { RetainedIdentities } from '../../internal/manager/retained-identity';
import { KeyedLock } from '../../internal/concurrency/keyed-lock';
import type { GroupAuthority } from '../groups/group-authority';
import type {
  SignalProtocolRelayServer,
  SignalProtocolRelayConnectionState,
  Unsubscribe,
} from '../../remote/signal-relay/types';
import type { SignalProtocolRemoteObjectStore } from '../../remote/object-store';
import { DefaultSignalProtocolManager } from '../../internal/manager';
import { DefaultSesameManager } from '../../internal/sesame';
import type {
  Ciphertext,
  IdentityType,
  PreKeyBundle,
  PublicKey,
} from '../../keys';
import { encodeCompositeIdentityV1 } from '../../keys/identity';
import type {
  PreKeyRotationResult,
  SendLogDevice,
  SignalProtocolClient,
  SignalProtocolLocalStore,
  SignalProtocolManager,
} from '../../types';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import {
  assertHookName,
  callHook,
  type SignalProtocolClientHooks,
} from '../contracts/event-hooks';
import type { KeyTransparencyFailureEvent } from '../key-transparency/event';
import type { KeyTransparencyRuntime } from '../key-transparency/runtime';
import type { KeyTransparencyCheckOutcome } from '../key-transparency/verified-search';
import { DeliveryStatusTracker } from '../send/delivery-status';
import { signalRelayReceiptIntakeOf } from '../signal-relay-wire/signal-relay-receipt-intake';
import { ProtocolAddress } from '../../types/address';
import {
  getActiveIdentityTypes,
  resolveSignalProtocolStrategy,
  type ProgressCallback,
  type SignalProtocolClientConfig,
} from '../config';
import type {
  SesameManager,
  SesameMessage,
  SesameStats,
} from '../../internal/sesame/types';
import {
  resolveSignalProtocolLogger,
  type Logger,
} from '../../logger';
import {
  SenderKeyManager,
  type SenderKeyDistributionMessage,
} from '../../internal/protocol/sender-keys';
import {
  type BlockedRecipientsSyncInput,
  createDefaultSignalProtocolContentAdapter,
  type MediaAttachmentDeleteSyncInput,
  type GroupContentContext,
  type ReadSyncEntryInput,
  type RecipientUsernameSyncInput,
  type SignalProtocolContentAdapter,
  type ViewOnceOpenSyncInput,
} from '../contracts/content-adapter';
import { type GroupInitStatus } from '../groups/group-init-status';
import { IdentityChangeReporter } from './identity-change';
import { GroupSenderKeyOperations } from '../groups/group-sender-key-operations';
import {
  type GroupMembershipChecker,
  type GroupReceiveEvaluator,
} from '../groups/group-receive-authorization';
import { GroupFetcher } from '../groups/group-fetcher';
import { GroupKeySync } from '../groups/group-key-sync';
import { profileKeyExchange } from '../contracts/profile-key-exchange';
import {
  SignalProtocolServiceCipher,
  type OwnDeviceListChange,
} from '../cipher/service-cipher';
import { ResendableContent } from '../send/resendable-content';
import {
  decideContentRecovery,
  readLocalStoreProtection,
  resolveContentRecoveryPolicy,
  type ResolvedContentRecoveryPolicy,
} from '../contracts/storage-protection';
import type { ContentRecoveryStatus } from '../../types/protocol-config';
import type { DataMessageInput } from '../contracts/types';
import type {
  AttachmentTransferOptions,
  SignalProtocolClientContext,
  SendOptions,
  SendResult,
  SafetyNumber,
  IncomingEnvelope,
  PendingReceive,
  ProcessEnvelopeOptions,
  ReceiveOutcome,
} from '../contracts/types';
import { TypingAction } from '../contracts/types';
import * as MessageOps from '../send/messages';
import * as FileOps from '../media/files';
import * as KeyRotationOps from '../prekeys/key-rotation';
import * as SessionOps from './sessions';
import { SenderCertificateCache } from '../cipher/sender-certificate-cache';
import * as PreKeyOps from '../prekeys/prekeys';
import * as RetryOps from '../retry';
import { RetryRequestScheduler } from '../retry/retry-request-lifecycle';
import { ResendJobDriver } from '../retry/recovery-driver';
import { type StoredOutgoingDeviceMessage } from '../../local/store/reliability';
import { SendIntentDriver } from '../send/send-intent-driver';
import { ReceiveQueue } from '../receive/receive-queue';
import * as SignalProtocolRelaySubscriptionOps from '../receive/signal-relay-subscription';
import {
  SignalProtocolClientState,
  SIGNAL_PROTOCOL_CLIENT_CONSTANTS,
} from './state';
import {
  clientSignalProtocolRelayFanOut,
  type SignalProtocolRelayWork,
} from '../signal-relay-wire/signal-relay-work';
import type {
  FirstSyncInput,
  HostedSignalProtocolRelayFirstSyncCallback,
} from './first-sync-bundle';
import type { BoundedFanOut } from '../../internal/concurrency/bounded-fan-out';
import { type MediaAttachmentPointer } from '../../attachments/types';
import {
  StorageBackedSignalProtocolClientMedia,
  type SignalProtocolClientMedia,
} from '../media/media-queue';
import { GroupManager } from '../../internal/groups';
import type {
  DecryptedGroup,
  AccessControl,
  GroupMemberInput,
  GroupStateStore,
} from '../../internal/groups';
import type { GroupId } from '../../internal/groups/group-id';

const storageLock = new KeyedLock({
  timeoutMs: 30000, // 30 second timeout for storage initialization
  maxPending: 100, // Limit pending operations
});

/**
 * @internal The receivers that a hosted start binds before the client
 * starts. The client binds them before its first receive, so no content
 * arrives before them.
 */
export interface SignalProtocolClientStart {
  /** Applies each first-sync bundle from device 1. */
  readonly firstSync?: HostedSignalProtocolRelayFirstSyncCallback;
}

/** @internal Same client lifecycle with an owner-enforced existing identity. */
export function createClientWithRetainedIdentities(
  userId: string,
  config: SignalProtocolClientConfig,
  identities: RetainedIdentities,
  start?: SignalProtocolClientStart,
): Promise<DefaultSignalProtocolClient> {
  if (config.protocolManager !== undefined) {
    throw new TypeError('Retained startup requires the SDK protocol manager.');
  }
  return createRetainedClient(userId, config, identities, start);
}

let createRetainedClient: (
  userId: string,
  config: SignalProtocolClientConfig,
  identities: RetainedIdentities | undefined,
  start?: SignalProtocolClientStart,
) => Promise<DefaultSignalProtocolClient>;

/**
 * @internal The `create` lifecycle with the receivers of a hosted start
 * bound before the first receive.
 */
export function createSignalProtocolClientWithStart(
  userId: string,
  config: SignalProtocolClientConfig,
  start: SignalProtocolClientStart,
): Promise<DefaultSignalProtocolClient> {
  return createRetainedClient(userId, config, undefined, start);
}

export class DefaultSignalProtocolClient implements SignalProtocolClient {
  static #retainedFactory = (createRetainedClient = (userId, config, identities, start) =>
    DefaultSignalProtocolClient.#createOwned(userId, config, identities, start));

  private readonly manager: SignalProtocolManager;
  private readonly _storage: SignalProtocolLocalStore;
  private readonly signalProtocolRelay?: SignalProtocolRelayServer;
  private readonly remoteObjectStore?: SignalProtocolRemoteObjectStore;
  private readonly config: SignalProtocolClientConfig;
  private readonly _userId: string;
  public readonly logger: Required<Logger>;
  private hooks: SignalProtocolClientHooks;
  /** The delivery status of the outgoing messages of this client. */
  private readonly deliveries: DeliveryStatusTracker;
  private readonly contentAdapter: SignalProtocolContentAdapter;

  // Multi-device support (Phase 2)
  public readonly deviceId: number;
  /** Get user ID for this client instance */
  public get userId(): string {
    return this._userId;
  }
  private readonly sesameManager: SesameManager; // Sesame protocol manager for multi-device support
  private readonly _address: ProtocolAddress; // Cached own address

  // Group messaging support (Sender Keys)
  private readonly senderKeyManager: SenderKeyManager;
  private readonly groupSenderKeys: GroupSenderKeyOperations;

  // Group state management
  private groupManager?: GroupManager;
  private groupSessionFor?: (authority: GroupAuthority) => {
    manager: GroupManager;
    endorsementManager?: GroupAuthority['endorsementManager'];
  };
  private groupStore?: GroupStateStore;
  /** Decides on received managed-group content. Set with a group store. */
  private groupReceiveEvaluator?: GroupReceiveEvaluator;
  /** The single fetcher that brings each group up to its claimed revision. */
  private groupFetcher?: GroupFetcher;
  private groupKeySync?: GroupKeySync;
  /** The current membership that a retry resend of group content needs. */
  private readonly groupMembership: GroupMembershipChecker;
  /** The processor of the stored receive records. */
  private readonly receiveQueue: ReceiveQueue;

  // Cipher coordination (encrypts/decrypts, routes to appropriate cipher)
  private readonly cipher: SignalProtocolServiceCipher;

  // The relay request bound that every fan-out of this client shares
  private readonly fanOut: BoundedFanOut;

  /**
   * Durable media job facade backed by the configured Signal Protocol local store.
   *
   * Use this for background-safe attachment uploads, downloads, and cleanup
   * when the app provides media lifecycle callbacks in `config.media`.
   */
  public readonly media: SignalProtocolClientMedia;

  /**
   * Indicates the result of initial server sync during create().
   * 'synced' = successful, 'failed' = sync threw (offline mode), 'none' = no relay configured.
   */
  private _syncStatus: 'synced' | 'failed' | 'none' = 'none';
  get syncStatus(): 'synced' | 'failed' | 'none' {
    return this._syncStatus;
  }

  /** The validated content recovery policy, with its defaults applied. */
  private readonly contentRecoveryPolicy: ResolvedContentRecoveryPolicy;
  private readonly _contentRecoveryStatus: ContentRecoveryStatus;
  /** True after the client logged that a group send went out as `Default`, not `Resendable`. */
  private resendableDowngradeLogged = false;
  /** The resendable content that this client keeps, and its retention. */
  private readonly resendableContent: ResendableContent;
  /** Whether this client keeps resendable content to answer retry requests. */
  get contentRecoveryStatus(): ContentRecoveryStatus {
    return this._contentRecoveryStatus;
  }

  private readonly stoppedSignalProtocolRelayConnection: SignalProtocolRelayConnectionState = {
    state: 'stopped',
    since: Date.now(),
  };
  /** The connection state of the relay subscription. Reads `stopped` when no */
  get relayConnectionState(): SignalProtocolRelayConnectionState {
    return this.signalProtocolRelay?.relayConnectionState ?? this.stoppedSignalProtocolRelayConnection;
  }
  /** Subscribe to relay connection transitions. Without a relay, the listener */
  public subscribeRelayConnectionState(
    listener: (state: SignalProtocolRelayConnectionState) => void
  ): Unsubscribe {
    return this.signalProtocolRelay?.subscribeRelayConnectionState(listener) ?? (() => undefined);
  }

  private signalProtocolRelayUnsubscribe?: Unsubscribe;

  /** Cached sender certificate owner for sealed sender, initialized lazily. */
  private senderCertificateCache?: SenderCertificateCache;

  /**
   * Centralized state management for retry/rotation tracking
   * @see SignalProtocolClientState for state details
   */
  private readonly state = new SignalProtocolClientState();

  /**
   * The delivery receipt sends in progress, from a batch timer, the batch
   * bound, stopRelaySubscription(), or stop(): the relay work item of each
   * send, and the promise that settles when the send finishes. While stop()
   * holds the batches, only stop() starts a send. stop() waits until its
   * receipt deadline for the sends that are in progress when it starts,
   * except a send that an earlier stop() stopped, and for the sends that it
   * starts. It does not stop them before then.
   */
  private readonly deliveryReceiptSends = new Map<SignalProtocolRelayWork, Promise<void>>();

  private readonly retryRequests: RetryRequestScheduler;

  private readonly resendJobs: ResendJobDriver;

  /** Ends the subscription of the resend job driver to relay connection states. */
  private resendJobsOnConnect: (() => void) | undefined;

  /**
   * Replays the open sends of the outbox, and ends each at its posting
   * deadline. It starts with the retry request scheduler, at each relay
   * transition to connected, and at the earliest deadline of an open send,
   * and stop() stops it. Each pass is relay work, so its hooks run through
   * that work. A replay runs the send path of an application call, so it
   * takes the intent lock of the send.
   */
  private readonly sendIntents: SendIntentDriver;

  /** Ends the subscription of the send driver to relay connection states. */
  private sendDriverOnConnect: (() => void) | undefined;
  private receiptIntakeUnsubscribe: Unsubscribe | undefined;

  /**
   * The stop() in progress. It is set before a step of stop() runs, so a
   * stop() call that overlaps it, also from a step, waits for it, and a
   * subscription start is refused.
   */
  private stopping?: Promise<void>;

  /** True from the start of the retry lifecycle until stop(). */
  private retryLifecycleStarted = false;

  /** The key transparency checks of a hosted client, or `undefined`. */
  private keyTransparency: KeyTransparencyRuntime | undefined;
  /** Get retry rate limiting state for retry operations */
  private get rateLimitState(): RetryOps.RetryRateLimitState {
    return this.state.getRateLimitState();
  }

  // Constants are now imported from state.ts for single source of truth
  // See SIGNAL_PROTOCOL_CLIENT_CONSTANTS for timing and retry configuration

  /**
   * Private constructor - use DefaultSignalProtocolClient.create() to instantiate
   *
   * @param userId - User identifier
   * @param deviceId - Device identifier (1 = primary, 2-5 = linked devices)
   * @param config - Configuration for the client
   */
    private constructor(userId: string, deviceId: number, config: SignalProtocolClientConfig) {
    if (
      config.deliveryReceipts !== undefined &&
      !['auto', 'always', 'off'].includes(config.deliveryReceipts)
    ) {
      throw new Error("deliveryReceipts must be 'auto', 'always', or 'off'");
    }
    const maxSkip = config.ratchetConfig?.maxSkip;
    if (maxSkip !== undefined && (!Number.isSafeInteger(maxSkip) || maxSkip <= 0)) {
      throw new Error('ratchetConfig.maxSkip must be a positive integer.');
    }
    this._userId = userId;
    this.deviceId = deviceId;
    this.config = config;
    this.logger = resolveSignalProtocolLogger(config.logger);
    for (const name of Object.keys(config.hooks ?? {})) assertHookName(name);
    this.hooks = config.hooks || {};
    this.contentAdapter = config.contentAdapter ?? createDefaultSignalProtocolContentAdapter();

    // Dependency injection: use the provided relay adapter when configured.
    this.signalProtocolRelay = config.relay;
    // A relay adapter that sends relay requests itself shares its bound.
    this.fanOut = clientSignalProtocolRelayFanOut(config.relay);

    // Dependency injection: use the remote object store for encrypted attachments.
    this.remoteObjectStore = config.remoteObjectStore;

    // Dependency injection: Storage is always provided by create() callers.
    if (!config.storage) {
      throw new Error('Storage must be provided by DefaultSignalProtocolClient.create() callers');
    }
    this._storage = config.storage;
    this.retryRequests = ConstructorWiringOps.createRetryRequestScheduler(this.coreHost);
    this.resendJobs = ConstructorWiringOps.createResendJobDriver(this.coreHost);
    this.sendIntents = ConstructorWiringOps.createSendIntentDriver(this.coreHost);
    // The store declares its protection. The policy decides from it whether
    // the client keeps resendable content.
    this.contentRecoveryPolicy = resolveContentRecoveryPolicy(config.protocol?.contentRecovery);
    this.receiveQueue = ConstructorWiringOps.createReceiveQueue(this.coreHost, config);
    this._contentRecoveryStatus = decideContentRecovery(
      readLocalStoreProtection(this._storage),
      this.contentRecoveryPolicy,
      config.groups?.resolveAciBytesByUserIds
        ? 'managed'
        : this.contentRecoveryPolicy.isCurrentMember
          ? 'hook'
          : 'none'
    );
    this.resendableContent = new ResendableContent(
      this._storage,
      this.contentRecoveryPolicy.retentionMs
    );
    this.deliveries = new DeliveryStatusTracker(this._storage);
    (
      this._storage as SignalProtocolLocalStore & {
        setLogger?: (logger?: Logger) => void;
      }
    ).setLogger?.(this.logger);

    this.media = new StorageBackedSignalProtocolClientMedia({
      storage: this._storage,
      remoteObjectStore: this.remoteObjectStore,
      config: config.media,
    });

    // Each identity that the trust gate refuses for a changed identity runs
    // `onIdentityChanged` once. The refused session work does not wait for it.
    const identityChanges = new IdentityChangeReporter({
      storage: this._storage,
      ownUserId: userId,
      isObserved: () => typeof this.hooks.onIdentityChanged === 'function',
      report: (event) => callHook(this.hooks, 'onIdentityChanged', event),
      logger: this.logger,
    });

    // Dependency injection: Use provided protocol manager or create new one with our storage,
    // protocol strategy, and skip limit. A provided manager keeps its own skip limit.
    this.manager =
      config.protocolManager ??
      new DefaultSignalProtocolManager(
        this._storage,
        config.protocolStrategy,
        this.logger,
        config.ratchetConfig?.maxSkip,
        { onUntrustedIdentity: identityChanges.observe }
      );

    // Validate manager was created successfully before initializing Sesame
    if (!this.manager) {
      throw new EncryptionError(
        'Protocol manager must be initialized before Sesame manager',
        EncryptionErrorCode.INITIALIZATION_FAILED
      );
    }

    // Initialize Sesame manager for multi-device support
    this.sesameManager = new DefaultSesameManager(
      this._storage,
      {}, // Use default Sesame config
      this.manager,
      undefined,
      this.logger
    );

    // Wire up MessageRecord storage for retry request support (SESAME spec §6.2).
    // A refused content recovery keeps no record, so a pairwise retry request
    // resets the session with no content.
    // A record keeps no sender key distribution, so no chain key rests in it.
    if (this._contentRecoveryStatus.enabled) {
      this.sesameManager.setMessageRecordStore(this._storage, (plaintext) =>
        this.contentAdapter.withoutSenderKeyDistribution(plaintext)
      );
    }

    // Initialize Sender Key manager for group messaging
    this.senderKeyManager = new SenderKeyManager(this._storage, config?.senderKeys, this.logger);
    this.groupSenderKeys = new GroupSenderKeyOperations(this._storage, userId, deviceId);

    // Initialize the group manager if configured
    const groupSetup = ConstructorWiringOps.createGroupStoreAndSessionFactory(this.coreHost, config);
    this.groupStore = groupSetup.groupStore;
    this.groupSessionFor = groupSetup.groupSessionFor;
    this.groupManager = groupSetup.groupManager;

    // Initialize cipher for encrypt/decrypt coordination
    this.cipher = new SignalProtocolServiceCipher(
      this._userId,
      deviceId,
      this.sesameManager,
      this.senderKeyManager,
      this._storage,
      this.signalProtocolRelay,
      this.remoteObjectStore,
      this.contentAdapter,
      this.logger,
      this.fanOut
    );
    if (this.groupManager) {
      this.cipher.setGroupSendBarrierChecker((groupId) =>
        this.groupManager!.assertGroupSendAllowed(groupId)
      );
    }

    // The client applies each Relay delivery receipt of its relay.
    if (this.signalProtocolRelay) {
      this.receiptIntakeUnsubscribe = signalRelayReceiptIntakeOf(this.signalProtocolRelay)?.subscribe((receipt) => this.receiveSignalProtocolRelayReceipt(receipt));
    }

    // Set up auto-session establishment and stale-session refresh.
    const sessions = ReceiptControllerOps.sendSessionCallbacks(this.coreHost, () => this.ctx);
    if (sessions) this.cipher.setSessionCallbacks(sessions);
    // A sync payload has no send result, so the cipher reports its error.
    this.cipher.setRelayProtocolErrorReporter((error) =>
      callHook(this.hooks, 'onRelayProtocolError', error)
    );

    const wired = ConstructorWiringOps.wireCipherAndGroupSubsystems(this.coreHost, userId, config);
    this.groupFetcher = wired.groupFetcher;
    this.groupKeySync = wired.groupKeySync;
    this.groupReceiveEvaluator = wired.groupReceiveEvaluator;
    this.groupMembership = wired.groupMembership;

    // NOTE: hooks are initialized in constructor (this.hooks = config?.hooks || {})

    if (config?.enableDebugLogging) {
      this.logger.debug('DefaultSignalProtocolClient created', {
        category: 'E2EE',
        data: { userId, deviceId, config: LifecycleOps.sanitizeConfig(this.coreHost, config) },
      });
    }

    // Cache own address (userId and deviceId are immutable)
    this._address = ProtocolAddress.create(this.userId, this.deviceId);
  }
  /** Get client context for operation modules */
  private get ctx(): SignalProtocolClientContext {
    return {
      userId: this.userId,
      deviceId: this.deviceId,
      manager: this.manager,
      storage: this._storage,
      relay: this.signalProtocolRelay,
      remoteObjectStore: this.remoteObjectStore,
      config: this.config,
      logger: this.logger,
      hooks: this.hooks,
      sesameManager: this.sesameManager,
      contentAdapter: this.contentAdapter,
      profileKeys: profileKeyExchange(this),
      deliveries: this.deliveries,
      resendableContent: this.resendableContent,
      scheduleRetryRequest: (at) => this.retryRequests.schedule(at),
      retryTerminalReset: (context) => ReceiptControllerOps.retryTerminalReset(this.coreHost, context),
      recipientRegistrationId: (recipientUserId, recipientDeviceId) =>
        this.cipher.recipientRegistrationId(recipientUserId, recipientDeviceId),
      refreshStaleSession: (context, recipientUserId, recipientDeviceId) =>
        this.refreshRefusedSession(context, recipientUserId, recipientDeviceId),
      sealReceipt: (recipientUserId, recipientDeviceId, ciphertextBase64) =>
        this.cipher.sealReceipt(recipientUserId, recipientDeviceId, ciphertextBase64),
      sealRetryRequest: (recipientUserId, recipientDeviceId, payloadBase64) =>
        this.cipher.sealRetryRequest(recipientUserId, recipientDeviceId, payloadBase64),
    };
  }
  /** Whether the client enables and configures sealed sender. */
  get isSealedSenderEnabled(): boolean {
    const ss = this.config.sealedSender;
    return !!(ss && ss.deliveryMode !== 'disabled' && ss.trustRoots.length > 0);
  }
  /** Fetch (or return cached) sender certificate for sealed sender. */
  async fetchSenderCertificate(): Promise<string> {
    this.senderCertificateCache ??= new SenderCertificateCache({
      userId: this.userId,
      deviceId: this.deviceId,
      storage: this._storage,
      sealedSender: this.config.sealedSender,
      signalProtocolRelay: this.signalProtocolRelay,
    });
    return this.senderCertificateCache.fetch();
  }
  private get groups(): Promise<GroupManager> {
    return GroupWiringOps.resolveGroupSession(this.coreHost).then((session) => session.manager);
  }
  /** Get retry configuration for retry operations */
  private get retryConfig(): RetryOps.RetryConfig {
    return {
      keyRotationDebounceMs: SIGNAL_PROTOCOL_CLIENT_CONSTANTS.KEY_ROTATION_DEBOUNCE_MS,
    };
  }
  /** Get retry response state for retry operations */
  private get retryResponseState(): RetryOps.RetryResponseState {
    return this.state.getRetryResponseState();
  }
  /** Get relay subscription state (passed to signal-relay-subscription module) */
  private get signalRelaySubscriptionState(): SignalProtocolRelaySubscriptionOps.SignalProtocolRelaySubscriptionState {
    return this.state.getSignalProtocolRelaySubscriptionState();
  }
  /** Get relay subscription config */
  private get signalRelaySubscriptionConfig(): SignalProtocolRelaySubscriptionOps.SignalProtocolRelaySubscriptionConfig {
    return {
      keyRotationDebounceMs: SIGNAL_PROTOCOL_CLIENT_CONSTANTS.KEY_ROTATION_DEBOUNCE_MS,
    };
  }
  /** Create and initialize a new DefaultSignalProtocolClient instance. */
  static async create(
    userId: string,
    config: SignalProtocolClientConfig
  ): Promise<DefaultSignalProtocolClient> {
    return DefaultSignalProtocolClient.#createOwned(userId, config);
  }
  static async #createOwned(
    userId: string,
    config: SignalProtocolClientConfig,
    retained?: RetainedIdentities,
    start?: SignalProtocolClientStart,
  ): Promise<DefaultSignalProtocolClient> {
    const deviceId = config?.deviceId ?? 1; // Default to primary device

    // Use locking to prevent race conditions when multiple create() calls happen concurrently.
    // The lock allows only one storage instance per userId, which prevents database lock
    // contention and session state corruption.
    return storageLock.acquire(`storage-init-${userId}`, async () => {
      // Storage is required - DefaultSignalProtocolClient is platform-agnostic
      // Each platform must provide its own storage implementation
      if (!config?.storage) {
        throw new Error(
          'DefaultSignalProtocolClient.create() requires storage. ' +
            'Expo: import { expoStore } from "@open-e2ee/signal-protocol-sdk/local/store/expo"; ' +
            'React Native: import { reactNativeStore } from "@open-e2ee/signal-protocol-sdk/local/store/react-native"; ' +
            'Web: import { webSqliteStore } from "@open-e2ee/signal-protocol-sdk/local/store/web-sqlite", ' +
            'or where OPFS is unavailable, import { indexedDbStore } from "@open-e2ee/signal-protocol-sdk/local/store/web"; ' +
            'Node: import { nodeStore } from "@open-e2ee/signal-protocol-sdk/local/store/node";'
        );
      }

      const finalConfig: SignalProtocolClientConfig = {
        ...config,
        protocolStrategy: resolveSignalProtocolStrategy(config),
        storage: config.storage,
      };
      const activeIdentityTypes = getActiveIdentityTypes(finalConfig);

      if (deviceId > 1 && !retained) {
        for (const identityType of activeIdentityTypes) {
          const hasIdentityKey = await finalConfig.storage.hasIdentityKey(identityType);
          if (!hasIdentityKey) {
            throw new Error(
              `Linked device ${deviceId} requires a provisioned ${identityType.toUpperCase()} identity key in storage. ` +
                'Import the account identity by device transfer or by an application channel, ' +
                'then create the client with that storage.'
            );
          }
        }
      }

      const client = new DefaultSignalProtocolClient(userId, deviceId, finalConfig);
      client.cipher.setFirstSyncReceiver(start?.firstSync);
      await LifecycleOps.startClientLifecycle(client.coreHost, finalConfig, retained);
      return client;
    });
  }
  /** Sync the public prekey bundle to the configured relay. */
  async syncToServer(onProgress?: ProgressCallback): Promise<void> {
    return LifecycleOps.syncToServer(this.coreHost, onProgress);
  }
  /** Explicitly rotate this account's relay identity using a caller-authenticated */
  async rotateAccountIdentity(
    expectedCurrentCommitment: Uint8Array,
    identityType: IdentityType = 'aci'
  ): Promise<void> {
    return LifecycleOps.rotateAccountIdentity(this.coreHost, expectedCurrentCommitment, identityType);
  }
  /** Force complete key reset (development/debugging only). */
  async forceCompleteKeyReset(): Promise<PreKeyOps.ForceKeyResetResult> {
    return LifecycleOps.forceCompleteKeyReset(this.coreHost);
  }
  /** Check whether the client completed initialization */
  async isInitialized(): Promise<boolean> {
    return await this._storage.hasIdentityKey();
  }
  /** Get client's identity public key */
  async getIdentityPublicKey(): Promise<PublicKey> {
    const identityKey = await this._storage.getIdentityKey();
    if (!identityKey) {
      throw new EncryptionError(
        'Identity key not found - client not initialized',
        EncryptionErrorCode.INITIALIZATION_FAILED
      );
    }
    return identityKey.signingKey.publicKey;
  }
  /** Get the ProtocolAddress for this client's device. */
  address(): ProtocolAddress {
    return this._address;
  }
  /** Establish a new session with a specific remote device. */
  async establishSession(
    remoteAddress: ProtocolAddress,
    prekeyBundle: PreKeyBundle,
    recipientIdentityType: IdentityType = 'aci'
  ): Promise<void> {
    return SessionOps.establishSession(
      this.ctx,
      this.sesameManager,
      remoteAddress,
      prekeyBundle,
      recipientIdentityType
    );
  }
  /** Check if a session exists */
  async hasSession(remoteAddress: ProtocolAddress): Promise<boolean> {
    return SessionOps.hasSession(this.ctx, remoteAddress);
  }
  /** Delete a session */
  async deleteSession(remoteAddress: ProtocolAddress): Promise<void> {
    return SessionOps.deleteSession(this.ctx, remoteAddress);
  }
  /** Archive a session after a stale-device response. */
  async archiveSession(remoteAddress: ProtocolAddress): Promise<void> {
    return SessionOps.archiveSession(this.ctx, remoteAddress);
  }
  async encryptMessage(remoteAddress: ProtocolAddress, plaintext: string): Promise<Ciphertext> {
    return MessageOps.encryptMessage(this.ctx, remoteAddress, plaintext);
  }
  /** Decrypt a message from a session */
  async decryptMessage(remoteAddress: ProtocolAddress, ciphertext: Ciphertext): Promise<string> {
    return MessageOps.decryptMessage(this.ctx, remoteAddress, ciphertext);
  }
  /** Encrypt multiple messages in batch */
  async encryptMessages(
    remoteAddress: ProtocolAddress,
    plaintexts: string[]
  ): Promise<Ciphertext[]> {
    return MessageOps.encryptMessages(this.ctx, remoteAddress, plaintexts);
  }
  /** Decrypt multiple messages in batch */
  async decryptMessages(
    remoteAddress: ProtocolAddress,
    ciphertexts: Ciphertext[]
  ): Promise<string[]> {
    return MessageOps.decryptMessages(this.ctx, remoteAddress, ciphertexts);
  }
  /** Process an incoming encrypted message envelope. */
  async processIncomingEnvelope(
    envelope: IncomingEnvelope,
    options?: ProcessEnvelopeOptions
  ): Promise<ReceiveOutcome> {
    return LinkedDeviceSyncOps.processIncomingEnvelope(this.coreHost, envelope, options);
  }
  /** Complete a helper receive: delete its receive record and mark its */
  async completeReceive(messageId: string): Promise<void> {
    return LinkedDeviceSyncOps.completeReceive(this.coreHost, messageId);
  }
  /** List the stored receives in arrival order, one page at a time. A receive */
  async listPendingReceives(
    query: { ready?: boolean; after?: string; limit?: number } = {}
  ): Promise<{ items: PendingReceive[]; next?: string }> {
    return LinkedDeviceSyncOps.listPendingReceives(this.coreHost, query);
  }
  /** Remove one stored receive that the application gives up on, such as a */
  async discardPendingReceive(messageId: string): Promise<PendingReceive | null> {
    return LinkedDeviceSyncOps.discardPendingReceive(this.coreHost, messageId);
  }
  /** Run one pass of the receive queue now, and stop between records at the */
  async processPendingReceives(
    options: { deadlineMs?: number } = {}
  ): Promise<{ processed: number; remaining: number }> {
    return LinkedDeviceSyncOps.processPendingReceives(this.coreHost, options);
  }
  /** Decrypt one envelope with no receive record. */
  async decryptEnvelope(
    envelope: IncomingEnvelope
  ): Promise<{ plaintext: string; groupContext?: GroupContentContext }> {
    return LinkedDeviceSyncOps.decryptEnvelope(this.coreHost, envelope);
  }
  /** Process multiple incoming encrypted message envelopes. */
  async processIncomingEnvelopes(
    envelopes: IncomingEnvelope[],
    options?: ProcessEnvelopeOptions
  ): Promise<
    Array<
      | { envelope: IncomingEnvelope; outcome: ReceiveOutcome }
      | { envelope: IncomingEnvelope; error: Error }
    >
  > {
    return LinkedDeviceSyncOps.processIncomingEnvelopes(this.coreHost, envelopes, options);
  }
  /** Receive a pulled batch through the subscription content handler. */
  async receiveIncomingEnvelopes(envelopes: IncomingEnvelope[]): Promise<{
    processedMessageIds: string[];
    failedMessageIds: string[];
  }> {
    return LinkedDeviceSyncOps.receiveIncomingEnvelopes(this.coreHost, envelopes);
  }
  /**
   * @internal Set the listener of own device list changes. Each own device
   * list read and each own repair that adds or removes an own device record
   * calls it once. `undefined` removes it.
   */
  setOwnDeviceListListener(listener: ((change: OwnDeviceListChange) => void) | undefined): void {
    this.cipher.setOwnDeviceListListener(listener);
  }
  /**
   * @internal Attach the key transparency checks of a hosted client. They
   * run with the retry lifecycle: from its start until stop(), and again
   * after the next start. Each failure calls `onKeyTransparencyFailure`.
   */
  attachKeyTransparency(
    create: (report: (event: KeyTransparencyFailureEvent) => Promise<void>) => KeyTransparencyRuntime
  ): void {
    this.keyTransparency?.stop();
    const runtime = create((event) => callHook(this.hooks, 'onKeyTransparencyFailure', event));
    this.keyTransparency = runtime;
    if (this.retryLifecycleStarted) runtime.start();
  }
  /**
   * @internal Read the own device list once as relay work, and reconcile the
   * own device records. A stopped client reads nothing.
   */
  async refreshOwnDeviceList(): Promise<void> {
    await this.state.signalRelayWork.run((work) => this.cipher.refreshOwnDeviceList(work.stopSignal));
  }
  /**
   * @internal The first-sync serializer of the content adapter, bound to
   * the adapter, or undefined when the adapter has none.
   */
  firstSyncSerializer(): ((input: FirstSyncInput) => Uint8Array) | undefined {
    return LinkedDeviceSyncOps.firstSyncSerializer(this.coreHost);
  }
  /**
   * @internal Send serialized first-sync content to one listed own device as
   * relay work. See `SignalProtocolServiceCipher.sendFirstSyncToOwnDevice`.
   */
  async sendFirstSyncToOwnDevice(
    payload: Uint8Array,
    deviceId: number,
    timestamp: number,
    options: {
      readonly signal?: AbortSignal;
      readonly checkCopy?: (copy: StoredOutgoingDeviceMessage) => void;
    } = {}
  ): Promise<'accepted' | 'unlisted' | 'not-accepted'> {
    return LinkedDeviceSyncOps.sendFirstSyncToOwnDevice(this.coreHost, payload, deviceId, timestamp, options);
  }
  /**
   * @internal Commit a pulled batch as `receiveIncomingEnvelopes` does, and
   * keep each record held until `release` runs. A queue pass skips a held
   * record, so the hosted pull releases only after its acknowledgment.
   */
  async commitIncomingEnvelopes(envelopes: IncomingEnvelope[]): Promise<{
    processedMessageIds: string[];
    failedMessageIds: string[];
    release: () => void;
  }> {
    return LinkedDeviceSyncOps.commitIncomingEnvelopes(this.coreHost, envelopes);
  }
  /** Encrypt file blob with two-layer encryption */
  async encryptFile(
    remoteAddress: ProtocolAddress,
    fileBlob: Blob,
    mimeType?: string
  ): Promise<{
    encryptedBlob: Blob;
    keyId: string;
    encryptedKey: Ciphertext;
  }> {
    return FileOps.encryptFile(this.ctx, remoteAddress, fileBlob, mimeType);
  }
  /** Decrypt file blob */
  async decryptFile(
    remoteAddress: ProtocolAddress,
    encryptedBlob: Blob,
    encryptedKey: Ciphertext
  ): Promise<Blob> {
    return FileOps.decryptFile(this.ctx, remoteAddress, encryptedBlob, encryptedKey);
  }
  /** Encrypt multiple files in batch */
  async encryptFiles(
    remoteAddress: ProtocolAddress,
    files: Array<{ blob: Blob; mimeType?: string }>
  ): Promise<
    Array<{
      encryptedBlob: Blob;
      keyId: string;
      encryptedKey: Ciphertext;
    }>
  > {
    return FileOps.encryptFiles(this.ctx, remoteAddress, files);
  }
  /** Decrypt multiple files in batch */
  async decryptFiles(
    remoteAddress: ProtocolAddress,
    files: Array<{
      encryptedBlob: Blob;
      encryptedKey: Ciphertext;
    }>
  ): Promise<Blob[]> {
    return FileOps.decryptFiles(this.ctx, remoteAddress, files);
  }
  /** Send encrypted content to a user or group */
  async send(
    recipientId: string,
    content: DataMessageInput | string | Uint8Array,
    options?: SendOptions
  ): Promise<SendResult> {
    return LinkedDeviceSyncOps.send(this.coreHost, recipientId, content, options);
  }
  async resendMessage(clientMessageId: string): Promise<SendResult> {
    return LinkedDeviceSyncOps.resendMessage(this.coreHost, clientMessageId);
  }
  async forgetSentContent(clientMessageId: string): Promise<boolean> {
    return LinkedDeviceSyncOps.forgetSentContent(this.coreHost, clientMessageId);
  }
  async getPendingRecipients(clientMessageId: string): Promise<SendLogDevice[]> {
    return LinkedDeviceSyncOps.getPendingRecipients(this.coreHost, clientMessageId);
  }
  async uploadAttachment(
    data: Uint8Array,
    options: SendOptions & { mimeType: string }
  ): Promise<import('../contracts/types').PreparedAttachmentUpload> {
    return LinkedDeviceSyncOps.uploadAttachment(this.coreHost, data, options);
  }
  async downloadAttachment(
    attachment: MediaAttachmentPointer,
    options?: AttachmentTransferOptions
  ): Promise<import('../contracts/types').DownloadedAttachment> {
    return LinkedDeviceSyncOps.downloadAttachment(this.coreHost, attachment, options);
  }
  async deleteRemoteAttachment(
    attachment: MediaAttachmentPointer,
    options?: Pick<AttachmentTransferOptions, 'signal' | 'onProgress'>
  ): Promise<void> {
    return LinkedDeviceSyncOps.deleteRemoteAttachment(this.coreHost, attachment, options);
  }
  /** Generate safety number for verifying identity with another user */
  async verify(
    userId: string,
    identityType: import('../../keys').IdentityType = 'aci'
  ): Promise<SafetyNumber> {
    return SessionOps.verify(this.ctx, userId, identityType);
  }
  /** Check the pinned identity of a contact against the identity log of the */
  async checkContactKeyTransparency(userId: string): Promise<KeyTransparencyCheckOutcome> {
    const runtime = this.keyTransparency;
    if (runtime === undefined) return { kind: 'unavailable', reason: 'not-pinned' };
    return runtime.checkContact(userId, async () => {
      const record = await this._storage.getContactIdentity(ProtocolAddress.create(userId, 1), 'aci');
      return record === null ? undefined : encodeCompositeIdentityV1(record.identity);
    });
  }
  /** Confirm an authenticated comparison of the currently displayed tuple. */
  async confirmSafetyNumber(
    confirmation: import('../contracts/types').SafetyNumberConfirmation
  ): Promise<void> {
    await SessionOps.confirmSafetyNumber(this.ctx, confirmation);
  }
  /** Accept an authenticated composite-identity rotation and reset bound sessions. */
  async acceptIdentityRotation(
    userId: string,
    identity: import('../../keys').CompositeIdentityV1,
    identityType: import('../../keys').IdentityType = 'aci'
  ): Promise<import('../../keys').ContactIdentityRecord> {
    return SessionOps.acceptIdentityRotation(this.ctx, userId, identity, identityType);
  }
  /** Mark a message as read/delivered */
  async markAsRead(messageId: string): Promise<void> {
    return ReceiptControllerOps.markAsRead(this.coreHost, messageId);
  }
  /** Register a hook callback after construction */
  registerHook<K extends keyof import('../contracts/event-hooks').SignalProtocolClientHooks>(
    name: K,
    callback: NonNullable<import('../contracts/event-hooks').SignalProtocolClientHooks[K]>
  ): void {
    return ReceiptControllerOps.registerHook(this.coreHost, name, callback);
  }
  /** Start relay subscription for automatic message decryption */
  startRelaySubscription(): void {
    return ReceiptControllerOps.startRelaySubscription(this.coreHost);
  }
  /** Stop the relay subscription */
  stopRelaySubscription(): void {
    return ReceiptControllerOps.stopRelaySubscription(this.coreHost);
  }
  /** Send read receipt to original message sender (all devices) */
  async sendReadReceipt(recipientUserId: string, timestamps: number[]): Promise<void> {
    return ReceiptControllerOps.sendReadReceipt(this.coreHost, recipientUserId, timestamps);
  }
  /** Send viewed receipt to original message sender (all devices). */
  async sendViewedReceipt(recipientUserId: string, timestamps: number[]): Promise<void> {
    return ReceiptControllerOps.sendViewedReceipt(this.coreHost, recipientUserId, timestamps);
  }
  /** Sync local read state to our other linked devices. */
  async syncReadToLinkedDevices(entries: ReadSyncEntryInput[]): Promise<void> {
    return LinkedDeviceSyncOps.syncReadToLinkedDevices(this.coreHost, entries);
  }
  /** Sync a local view-once open event to our other linked devices. */
  async syncViewOnceOpenToLinkedDevices(entry: ViewOnceOpenSyncInput): Promise<void> {
    return LinkedDeviceSyncOps.syncViewOnceOpenToLinkedDevices(this.coreHost, entry);
  }
  /** Sync a local media attachment delete event to our other linked devices. */
  async syncMediaAttachmentDeleteToLinkedDevices(
    entry: MediaAttachmentDeleteSyncInput
  ): Promise<void> {
    return LinkedDeviceSyncOps.syncMediaAttachmentDeleteToLinkedDevices(this.coreHost, entry);
  }
  /** Sync local account-level communication/privacy configuration to our other linked devices. */
  async syncConfigurationToLinkedDevices(
    configuration: import('../contracts/content-adapter').ConfigurationSyncInput
  ): Promise<void> {
    return LinkedDeviceSyncOps.syncConfigurationToLinkedDevices(this.coreHost, configuration);
  }
  /** Sync local username and username-link state to the account's other linked devices. */
  async syncUsernameStateToLinkedDevices(
    usernameState: import('../contracts/content-adapter').UsernameStateSyncInput
  ): Promise<void> {
    return LinkedDeviceSyncOps.syncUsernameStateToLinkedDevices(this.coreHost, usernameState);
  }
  /** Sync learned recipient username metadata to the account's other linked devices. */
  async syncRecipientUsernameToLinkedDevices(
    recipientUsername: RecipientUsernameSyncInput
  ): Promise<void> {
    return LinkedDeviceSyncOps.syncRecipientUsernameToLinkedDevices(this.coreHost, recipientUsername);
  }
  /** Sync local safety-number verification state to our other linked devices. */
  async syncVerificationStateToLinkedDevices(
    verificationState: import('../contracts/content-adapter').VerificationStateSyncInput
  ): Promise<void> {
    return LinkedDeviceSyncOps.syncVerificationStateToLinkedDevices(this.coreHost, verificationState);
  }
  /** Sync task-notification acknowledgment state to our other linked devices. */
  async syncTaskNotificationAckToLinkedDevices(
    input: Omit<import('../contracts/content-adapter').TaskNotificationAckSyncInput, 'acknowledgedOnDevice'>
  ): Promise<void> {
    return LinkedDeviceSyncOps.syncTaskNotificationAckToLinkedDevices(this.coreHost, input);
  }
  /** Sync the current blocked-recipient snapshot to the account's other linked devices. */
  async syncBlockedRecipientsToLinkedDevices(blocked: BlockedRecipientsSyncInput): Promise<void> {
    return LinkedDeviceSyncOps.syncBlockedRecipientsToLinkedDevices(this.coreHost, blocked);
  }
  /** Send typing indicator to conversation recipient */
  async sendTypingIndicator(
    recipientUserId: string,
    recipientDeviceId: number,
    conversationId: string,
    action: TypingAction,
    groupId?: string
  ): Promise<void> {
    return ReceiptControllerOps.sendTypingIndicator(this.coreHost, recipientUserId, recipientDeviceId, conversationId, action, groupId);
  }
  /** Stop the Signal Protocol client and clean up resources */
  async stop(): Promise<void> {
    return LifecycleOps.stop(this.coreHost);
  }
  /** Receive and decrypt message from another device (multi-device support) */
  async receive(message: SesameMessage): Promise<string> {
    return this.cipher.decryptPairwise(message);
  }
  /** Get Sesame session statistics (for debugging) */
  async getSesameStats(): Promise<SesameStats> {
    return this.sesameManager.getStats();
  }
  /** Cleanup expired Sesame sessions */
  async cleanupExpiredSesameSessions(): Promise<number> {
    const cleaned = await this.sesameManager.cleanupExpiredSessions();
    this.logger.debug('Expired Sesame sessions cleaned up', {
      category: 'E2EE',
      data: { count: cleaned },
    });
    return cleaned;
  }
  /** Rotate the device's prekeys in one publication. */
  async rotatePreKeys(): Promise<PreKeyRotationResult> {
    return KeyRotationOps.rotatePreKeys(this.ctx);
  }
  /** Create a new sender key for group messaging */
  async createGroupSenderKey(groupId: string): Promise<{
    senderKeyId: string;
    distributionMessage: SenderKeyDistributionMessage;
  }> {
    return GroupWiringOps.createGroupSenderKey(this.coreHost, groupId);
  }
  /** Process a sender key distribution message from another group member */
  async processGroupSenderKeyDistribution(
    groupId: string,
    senderId: string,
    senderDeviceId: number,
    message: SenderKeyDistributionMessage
  ): Promise<void> {
    return GroupWiringOps.processGroupSenderKeyDistribution(this.coreHost, groupId, senderId, senderDeviceId, message);
  }
  /** Encrypt a message for group using sender key (O(1) encryption) */
  async encryptGroupMessage(groupId: string, plaintext: string): Promise<Uint8Array> {
    return GroupWiringOps.encryptGroupMessage(this.coreHost, groupId, plaintext);
  }
  /** Rotate sender key for a group (forward secrecy on membership changes). */
  async rotateGroupSenderKey(groupId: string): Promise<{
    senderKeyId: string;
    distributionMessage: SenderKeyDistributionMessage;
  }> {
    return GroupWiringOps.rotateGroupSenderKey(this.coreHost, groupId);
  }
  /** Delete sender key when leaving a group */
  async deleteGroupSenderKey(groupId: string): Promise<void> {
    return GroupWiringOps.deleteGroupSenderKey(this.coreHost, groupId);
  }
  /** Check if we have a sender key for a group */
  async hasGroupSenderKey(groupId: string): Promise<boolean> {
    return GroupWiringOps.hasGroupSenderKey(this.coreHost, groupId);
  }
  /** Get the current sender key distribution message for a group */
  async getGroupSenderKeyDistribution(
    groupId: string
  ): Promise<SenderKeyDistributionMessage | null> {
    return GroupWiringOps.getGroupSenderKeyDistribution(this.coreHost, groupId);
  }
  /** Distribute sender key to a specific user via pairwise encryption. */
  async distributeSenderKeyToUser(groupId: string, recipientUserId: string): Promise<void> {
    return GroupWiringOps.distributeSenderKeyToUser(this.coreHost, groupId, recipientUserId);
  }
  /** Distribute sender key to all group members. */
  async distributeGroupSenderKey(groupId: string, memberUserIds: string[]): Promise<void> {
    return GroupWiringOps.distributeGroupSenderKey(this.coreHost, groupId, memberUserIds);
  }
  /** Clean up expired message keys for a session */
  async cleanupExpiredKeys(remoteAddress: ProtocolAddress): Promise<boolean> {
    return SessionOps.cleanupExpiredKeys(this.ctx, remoteAddress);
  }
  /** Get encryption statistics */
  async getStats(): Promise<{
    hasIdentityKey: boolean;
    sessionCount: number;
    oneTimePreKeysCount: number;
  }> {
    return SessionOps.getStats(this.ctx);
  }
  /** Get health status for encryption sessions with a specific user. */
  async getSessionHealth(userId: string): Promise<import('../contracts/types').SessionHealthResult> {
    return SessionOps.getSessionHealth(this.ctx, userId);
  }
  /** Check prekey status and trigger warning if running low */
  async checkPreKeyStatus(): Promise<PreKeyOps.PreKeyStatusResult> {
    return PreKeyOps.checkPreKeyStatus(
      this.ctx,
      this.config.preKeyLowThreshold ?? 50,
      this.config.onPreKeyLow
    );
  }
  /** Clear all encryption data */
  async clearAllData(): Promise<void> {
    return LifecycleOps.clearAllData(this.coreHost);
  }
  /** Get statistics for a group sender key. */
  async getGroupSenderKeyStats(
    groupId: string,
    senderId: string,
    senderDeviceId: number
  ): Promise<{
    chainIndex: number;
    generation: number;
    skippedKeysCount: number;
  }> {
    return GroupWiringOps.getGroupSenderKeyStats(this.coreHost, groupId, senderId, senderDeviceId);
  }
  /** Handle group membership change with appropriate sender key actions. */
  async handleGroupMembershipChange(
    groupId: string,
    change: 'member_added' | 'member_removed' | 'metadata_changed'
  ): Promise<{
    rotated: boolean;
    distributionMessage?: SenderKeyDistributionMessage;
  }> {
    return GroupWiringOps.handleGroupMembershipChange(this.coreHost, groupId, change);
  }
  /** Create a new group. */
  async createGroup(
    creatorAci: Uint8Array,
    creatorProfileKey: Uint8Array,
    members: GroupMemberInput[],
    title: string,
    options?: {
      description?: string;
      accessControl?: Partial<AccessControl>;
      avatarUrl?: string;
      disappearingMessagesDuration?: number;
    }
  ): Promise<{ groupId: GroupId; masterKey: Uint8Array }> {
    return GroupWiringOps.createGroup(this.coreHost, creatorAci, creatorProfileKey, members, title, options);
  }
  /** Get decrypted group state (from cache or server). */
  async getGroupState(groupId: GroupId): Promise<DecryptedGroup> {
    return GroupWiringOps.getGroupState(this.coreHost, groupId);
  }
  /** Get the init status of a group on this device. */
  async getGroupInitStatus(groupId: GroupId): Promise<GroupInitStatus | null> {
    return GroupWiringOps.getGroupInitStatus(this.coreHost, groupId);
  }
  /** Sync group state from server. */
  async syncGroup(groupId: GroupId): Promise<DecryptedGroup> {
    return GroupWiringOps.syncGroup(this.coreHost, groupId);
  }
  /** Add a member to a group. */
  async addGroupMember(
    groupId: GroupId,
    editorAci: Uint8Array,
    member: GroupMemberInput
  ): Promise<void> {
    return GroupWiringOps.addGroupMember(this.coreHost, groupId, editorAci, member);
  }
  /** Accept this client's pending profile-key invitation. */
  async acceptGroupMemberInvitation(groupId: GroupId): Promise<void> {
    return GroupWiringOps.acceptGroupMemberInvitation(this.coreHost, groupId);
  }
  /** Decline this account's ACI- or PNI-keyed pending invitation. */
  async declineGroupMemberInvitation(
    groupId: GroupId,
    identity: 'aci' | 'pni' = 'aci'
  ): Promise<void> {
    return GroupWiringOps.declineGroupMemberInvitation(this.coreHost, groupId, identity);
  }
  /** Remove a member from a group. Triggers sender key rotation. */
  async removeGroupMember(
    groupId: GroupId,
    editorAci: Uint8Array,
    targetAci: Uint8Array
  ): Promise<void> {
    return GroupWiringOps.removeGroupMember(this.coreHost, groupId, editorAci, targetAci);
  }
  /** Leave a group. */
  async leaveGroup(groupId: GroupId, userAci: Uint8Array): Promise<void> {
    return GroupWiringOps.leaveGroup(this.coreHost, groupId, userAci);
  }
  /** Update a group's title. */
  async updateGroupTitle(groupId: GroupId, editorAci: Uint8Array, title: string): Promise<void> {
    return GroupWiringOps.updateGroupTitle(this.coreHost, groupId, editorAci, title);
  }
  /** Update a group's description. */
  async updateGroupDescription(
    groupId: GroupId,
    editorAci: Uint8Array,
    description: string
  ): Promise<void> {
    return GroupWiringOps.updateGroupDescription(this.coreHost, groupId, editorAci, description);
  }
  /** Update a group's access control. */
  async updateGroupAccessControl(
    groupId: GroupId,
    editorAci: Uint8Array,
    updates: Partial<AccessControl>
  ): Promise<void> {
    return GroupWiringOps.updateGroupAccessControl(this.coreHost, groupId, editorAci, updates);
  }
  /** Create an invite link for a group. */
  async createGroupInviteLink(groupId: GroupId, editorAci: Uint8Array): Promise<string> {
    return GroupWiringOps.createGroupInviteLink(this.coreHost, groupId, editorAci);
  }
  /** Join a group via invite link. */
  async joinGroupViaInviteLink(
    url: string,
    userAci: Uint8Array,
    userProfileKey: Uint8Array
  ): Promise<{ groupId: GroupId; status: 'joined' | 'pending_approval' }> {
    return GroupWiringOps.joinGroupViaInviteLink(this.coreHost, url, userAci, userProfileKey);
  }

  private initialize(...args: any[]): any { return (LifecycleOps.initialize as (...a: any[]) => any)(this.coreHost, ...args); }
  private regeneratePreKeysWithFreshIds(...args: any[]): any { return (LifecycleOps.regeneratePreKeysWithFreshIds as (...a: any[]) => any)(this.coreHost, ...args); }
  private flushPendingDeliveryReceipts(...args: any[]): any { return (ReceiptControllerOps.flushPendingDeliveryReceipts as (...a: any[]) => any)(this.coreHost, ...args); }
  private handleDeliveryReceipt(...args: any[]): any { return (ReceiptControllerOps.handleDeliveryReceipt as (...a: any[]) => any)(this.coreHost, ...args); }
  private handleTypingIndicator(...args: any[]): any { return (ReceiptControllerOps.handleTypingIndicator as (...a: any[]) => any)(this.coreHost, ...args); }
  private receiveSignalProtocolRelayReceipt(...args: any[]): any { return (ReceiptControllerOps.receiveSignalProtocolRelayReceipt as (...a: any[]) => any)(this.coreHost, ...args); }
  private refreshRefusedSession(...args: any[]): any { return (ReceiptControllerOps.refreshRefusedSession as (...a: any[]) => any)(this.coreHost, ...args); }
  private sendDeliveryReceipt(...args: any[]): any { return (ReceiptControllerOps.sendDeliveryReceipt as (...a: any[]) => any)(this.coreHost, ...args); }
  private sendRetryRequestInternal(...args: any[]): any { return (ReceiptControllerOps.sendRetryRequestInternal as (...a: any[]) => any)(this.coreHost, ...args); }
  private setSignalProtocolRelayBatching(...args: any[]): any { return (ReceiptControllerOps.setSignalProtocolRelayBatching as (...a: any[]) => any)(this.coreHost, ...args); }
  private signalRelaySubscriptionCallbacks(...args: any[]): any { return (ReceiptControllerOps.signalRelaySubscriptionCallbacks as (...a: any[]) => any)(this.coreHost, ...args); }
  private receiveForCaller(...args: any[]): any { return (LinkedDeviceSyncOps.receiveForCaller as (...a: any[]) => any)(this.coreHost, ...args); }

  private get coreHost(): ClientCoreHost {
    const self = this;
    const host: ClientCoreHost = {
      receiveForCaller: ((...args: any[]) => (self as any).receiveForCaller(...args)) as ClientCoreHost['receiveForCaller'],
      setSignalProtocolRelayBatching: ((...args: any[]) => (self as any).setSignalProtocolRelayBatching(...args)) as ClientCoreHost['setSignalProtocolRelayBatching'],
      sendDeliveryReceipt: ((...args: any[]) => (self as any).sendDeliveryReceipt(...args)) as ClientCoreHost['sendDeliveryReceipt'],
      refreshRefusedSession: ((...args: any[]) => (self as any).refreshRefusedSession(...args)) as ClientCoreHost['refreshRefusedSession'],
      receiveSignalProtocolRelayReceipt: ((...args: any[]) => (self as any).receiveSignalProtocolRelayReceipt(...args)) as ClientCoreHost['receiveSignalProtocolRelayReceipt'],
      handleTypingIndicator: ((...args: any[]) => (self as any).handleTypingIndicator(...args)) as ClientCoreHost['handleTypingIndicator'],
      handleDeliveryReceipt: ((...args: any[]) => (self as any).handleDeliveryReceipt(...args)) as ClientCoreHost['handleDeliveryReceipt'],
      initialize: ((...args: any[]) => (self as any).initialize(...args)) as ClientCoreHost['initialize'],
      client: self,
      get _contentRecoveryStatus() { return self._contentRecoveryStatus; },
      get _storage() { return self._storage; },
      get _syncStatus() { return self._syncStatus; },
      set _syncStatus(value) { self._syncStatus = value; },
      get _userId() { return self._userId; },
      get cipher() { return self.cipher; },
      get config() { return self.config; },
      get contentAdapter() { return self.contentAdapter; },
      get contentRecoveryPolicy() { return self.contentRecoveryPolicy; },
      get isSealedSenderEnabled() { return self.isSealedSenderEnabled; },
      fetchSenderCertificate: () => self.fetchSenderCertificate(),
      startRetryRequests: () => ReceiptControllerOps.startRetryRequests(host),
      establishMultiDeviceSessionsFor: (signalProtocolRelay, userId, establishment) =>
        establishMultiDeviceSessions(self, signalProtocolRelay, userId, establishment),
      get ctx() { return self.ctx; },
      get deliveries() { return self.deliveries; },
      get deliveryReceiptSends() { return self.deliveryReceiptSends; },
      get deviceId() { return self.deviceId; },
      get fanOut() { return self.fanOut; },
      get groupFetcher() { return self.groupFetcher; },
      get groupKeySync() { return self.groupKeySync; },
      get groupManager() { return self.groupManager; },
      get groupMembership() { return self.groupMembership; },
      get groupSenderKeys() { return self.groupSenderKeys; },
      get groupSessionFor() { return self.groupSessionFor; },
      get groupStore() { return self.groupStore; },
      get groups() { return self.groups; },
      get hooks() { return self.hooks; },
      get keyTransparency() { return self.keyTransparency; },
      get logger() { return self.logger; },
      get manager() { return self.manager; },
      get rateLimitState() { return self.rateLimitState; },
      get receiptIntakeUnsubscribe() { return self.receiptIntakeUnsubscribe; },
      set receiptIntakeUnsubscribe(value) { self.receiptIntakeUnsubscribe = value; },
      get receiveQueue() { return self.receiveQueue; },
      get remoteObjectStore() { return self.remoteObjectStore; },
      get resendJobs() { return self.resendJobs; },
      get resendJobsOnConnect() { return self.resendJobsOnConnect; },
      set resendJobsOnConnect(value) { self.resendJobsOnConnect = value; },
      get resendableContent() { return self.resendableContent; },
      get resendableDowngradeLogged() { return self.resendableDowngradeLogged; },
      set resendableDowngradeLogged(value) { self.resendableDowngradeLogged = value; },
      get retryConfig() { return self.retryConfig; },
      get retryLifecycleStarted() { return self.retryLifecycleStarted; },
      set retryLifecycleStarted(value) { self.retryLifecycleStarted = value; },
      get retryRequests() { return self.retryRequests; },
      get retryResponseState() { return self.retryResponseState; },
      get sendDriverOnConnect() { return self.sendDriverOnConnect; },
      set sendDriverOnConnect(value) { self.sendDriverOnConnect = value; },
      get sendIntents() { return self.sendIntents; },
      get senderKeyManager() { return self.senderKeyManager; },
      get sesameManager() { return self.sesameManager; },
      get signalProtocolRelay() { return self.signalProtocolRelay; },
      get signalProtocolRelayUnsubscribe() { return self.signalProtocolRelayUnsubscribe; },
      set signalProtocolRelayUnsubscribe(value) { self.signalProtocolRelayUnsubscribe = value; },
      get signalRelaySubscriptionConfig() { return self.signalRelaySubscriptionConfig; },
      get signalRelaySubscriptionState() { return self.signalRelaySubscriptionState; },
      get state() { return self.state; },
      get stopping() { return self.stopping; },
      set stopping(value) { self.stopping = value; },
      get userId() { return self.userId; },
      acceptGroupMemberInvitation: ((...args: any[]) => (GroupWiringOps.acceptGroupMemberInvitation as any)(host, ...args)) as ClientCoreHost['acceptGroupMemberInvitation'],
      addGroupMember: ((...args: any[]) => (GroupWiringOps.addGroupMember as any)(host, ...args)) as ClientCoreHost['addGroupMember'],
      clearAllData: ((...args: any[]) => (LifecycleOps.clearAllData as any)(host, ...args)) as ClientCoreHost['clearAllData'],
      commitIncomingEnvelopes: ((...args: any[]) => (LinkedDeviceSyncOps.commitIncomingEnvelopes as any)(host, ...args)) as ClientCoreHost['commitIncomingEnvelopes'],
      completeReceive: ((...args: any[]) => (LinkedDeviceSyncOps.completeReceive as any)(host, ...args)) as ClientCoreHost['completeReceive'],
      createGroup: ((...args: any[]) => (GroupWiringOps.createGroup as any)(host, ...args)) as ClientCoreHost['createGroup'],
      createGroupInviteLink: ((...args: any[]) => (GroupWiringOps.createGroupInviteLink as any)(host, ...args)) as ClientCoreHost['createGroupInviteLink'],
      createGroupSenderKey: ((...args: any[]) => (GroupWiringOps.createGroupSenderKey as any)(host, ...args)) as ClientCoreHost['createGroupSenderKey'],
      declineGroupMemberInvitation: ((...args: any[]) => (GroupWiringOps.declineGroupMemberInvitation as any)(host, ...args)) as ClientCoreHost['declineGroupMemberInvitation'],
      decryptEnvelope: ((...args: any[]) => (LinkedDeviceSyncOps.decryptEnvelope as any)(host, ...args)) as ClientCoreHost['decryptEnvelope'],
      deleteGroupSenderKey: ((...args: any[]) => (GroupWiringOps.deleteGroupSenderKey as any)(host, ...args)) as ClientCoreHost['deleteGroupSenderKey'],
      deleteRemoteAttachment: ((...args: any[]) => (LinkedDeviceSyncOps.deleteRemoteAttachment as any)(host, ...args)) as ClientCoreHost['deleteRemoteAttachment'],
      discardPendingReceive: ((...args: any[]) => (LinkedDeviceSyncOps.discardPendingReceive as any)(host, ...args)) as ClientCoreHost['discardPendingReceive'],
      distributeGroupSenderKey: ((...args: any[]) => (GroupWiringOps.distributeGroupSenderKey as any)(host, ...args)) as ClientCoreHost['distributeGroupSenderKey'],
      distributeSenderKeyToUser: ((...args: any[]) => (GroupWiringOps.distributeSenderKeyToUser as any)(host, ...args)) as ClientCoreHost['distributeSenderKeyToUser'],
      downloadAttachment: ((...args: any[]) => (LinkedDeviceSyncOps.downloadAttachment as any)(host, ...args)) as ClientCoreHost['downloadAttachment'],
      encryptGroupMessage: ((...args: any[]) => (GroupWiringOps.encryptGroupMessage as any)(host, ...args)) as ClientCoreHost['encryptGroupMessage'],
      firstSyncSerializer: ((...args: any[]) => (LinkedDeviceSyncOps.firstSyncSerializer as any)(host, ...args)) as ClientCoreHost['firstSyncSerializer'],
      flushPendingDeliveryReceipts: ((...args: any[]) => (self as any).flushPendingDeliveryReceipts(...args)) as ClientCoreHost['flushPendingDeliveryReceipts'],
      forceCompleteKeyReset: ((...args: any[]) => (LifecycleOps.forceCompleteKeyReset as any)(host, ...args)) as ClientCoreHost['forceCompleteKeyReset'],
      forgetSentContent: ((...args: any[]) => (LinkedDeviceSyncOps.forgetSentContent as any)(host, ...args)) as ClientCoreHost['forgetSentContent'],
      getGroupInitStatus: ((...args: any[]) => (GroupWiringOps.getGroupInitStatus as any)(host, ...args)) as ClientCoreHost['getGroupInitStatus'],
      getGroupSenderKeyDistribution: ((...args: any[]) => (GroupWiringOps.getGroupSenderKeyDistribution as any)(host, ...args)) as ClientCoreHost['getGroupSenderKeyDistribution'],
      getGroupSenderKeyStats: ((...args: any[]) => (GroupWiringOps.getGroupSenderKeyStats as any)(host, ...args)) as ClientCoreHost['getGroupSenderKeyStats'],
      getGroupState: ((...args: any[]) => (GroupWiringOps.getGroupState as any)(host, ...args)) as ClientCoreHost['getGroupState'],
      getPendingRecipients: ((...args: any[]) => (LinkedDeviceSyncOps.getPendingRecipients as any)(host, ...args)) as ClientCoreHost['getPendingRecipients'],
      groupContentHint: ((...args: any[]) => (GroupWiringOps.groupContentHint as any)(host, ...args)) as ClientCoreHost['groupContentHint'],
      handleGroupMembershipChange: ((...args: any[]) => (GroupWiringOps.handleGroupMembershipChange as any)(host, ...args)) as ClientCoreHost['handleGroupMembershipChange'],
      hasGroupSenderKey: ((...args: any[]) => (GroupWiringOps.hasGroupSenderKey as any)(host, ...args)) as ClientCoreHost['hasGroupSenderKey'],
      joinGroupViaInviteLink: ((...args: any[]) => (GroupWiringOps.joinGroupViaInviteLink as any)(host, ...args)) as ClientCoreHost['joinGroupViaInviteLink'],
      leaveGroup: ((...args: any[]) => (GroupWiringOps.leaveGroup as any)(host, ...args)) as ClientCoreHost['leaveGroup'],
      listPendingReceives: ((...args: any[]) => (LinkedDeviceSyncOps.listPendingReceives as any)(host, ...args)) as ClientCoreHost['listPendingReceives'],
      markAsRead: ((...args: any[]) => (ReceiptControllerOps.markAsRead as any)(host, ...args)) as ClientCoreHost['markAsRead'],
      markMessageDeliveredSilently: ((...args: any[]) => (ReceiptControllerOps.markMessageDeliveredSilently as any)(host, ...args)) as ClientCoreHost['markMessageDeliveredSilently'],
      processGroupSenderKeyDistribution: ((...args: any[]) => (GroupWiringOps.processGroupSenderKeyDistribution as any)(host, ...args)) as ClientCoreHost['processGroupSenderKeyDistribution'],
      processIncomingEnvelope: ((...args: any[]) => (LinkedDeviceSyncOps.processIncomingEnvelope as any)(host, ...args)) as ClientCoreHost['processIncomingEnvelope'],
      processIncomingEnvelopes: ((...args: any[]) => (LinkedDeviceSyncOps.processIncomingEnvelopes as any)(host, ...args)) as ClientCoreHost['processIncomingEnvelopes'],
      processPendingReceives: ((...args: any[]) => (LinkedDeviceSyncOps.processPendingReceives as any)(host, ...args)) as ClientCoreHost['processPendingReceives'],
      receiveIncomingEnvelopes: ((...args: any[]) => (LinkedDeviceSyncOps.receiveIncomingEnvelopes as any)(host, ...args)) as ClientCoreHost['receiveIncomingEnvelopes'],
      regeneratePreKeysWithFreshIds: ((...args: any[]) => (self as any).regeneratePreKeysWithFreshIds(...args)) as ClientCoreHost['regeneratePreKeysWithFreshIds'],
      registerHook: ((...args: any[]) => (ReceiptControllerOps.registerHook as any)(host, ...args)) as ClientCoreHost['registerHook'],
      releaseDeliveries: ((...args: any[]) => (ReceiptControllerOps.releaseDeliveries as any)(host, ...args)) as ClientCoreHost['releaseDeliveries'],
      removeGroupMember: ((...args: any[]) => (GroupWiringOps.removeGroupMember as any)(host, ...args)) as ClientCoreHost['removeGroupMember'],
      resendMessage: ((...args: any[]) => (LinkedDeviceSyncOps.resendMessage as any)(host, ...args)) as ClientCoreHost['resendMessage'],
      rotateAccountIdentity: ((...args: any[]) => (LifecycleOps.rotateAccountIdentity as any)(host, ...args)) as ClientCoreHost['rotateAccountIdentity'],
      rotateGroupSenderKey: ((...args: any[]) => (GroupWiringOps.rotateGroupSenderKey as any)(host, ...args)) as ClientCoreHost['rotateGroupSenderKey'],
      send: ((...args: any[]) => (LinkedDeviceSyncOps.send as any)(host, ...args)) as ClientCoreHost['send'],
      sendFirstSyncToOwnDevice: ((...args: any[]) => (LinkedDeviceSyncOps.sendFirstSyncToOwnDevice as any)(host, ...args)) as ClientCoreHost['sendFirstSyncToOwnDevice'],
      sendReadReceipt: ((...args: any[]) => (ReceiptControllerOps.sendReadReceipt as any)(host, ...args)) as ClientCoreHost['sendReadReceipt'],
      sendRetryRequestInternal: ((...args: any[]) => (self as any).sendRetryRequestInternal(...args)) as ClientCoreHost['sendRetryRequestInternal'],
      sendSessionCallbacks: ((...args: any[]) => (ReceiptControllerOps.sendSessionCallbacks as any)(host, ...args)) as ClientCoreHost['sendSessionCallbacks'],
      sendTypingIndicator: ((...args: any[]) => (ReceiptControllerOps.sendTypingIndicator as any)(host, ...args)) as ClientCoreHost['sendTypingIndicator'],
      sendViewedReceipt: ((...args: any[]) => (ReceiptControllerOps.sendViewedReceipt as any)(host, ...args)) as ClientCoreHost['sendViewedReceipt'],
      sendWithContext: ((...args: any[]) => (LinkedDeviceSyncOps.sendWithContext as any)(host, ...args)) as ClientCoreHost['sendWithContext'],
      signalRelaySubscriptionCallbacks: ((...args: any[]) => (self as any).signalRelaySubscriptionCallbacks(...args)) as ClientCoreHost['signalRelaySubscriptionCallbacks'],
      startRelaySubscription: ((...args: any[]) => (self as any).startRelaySubscription(...args)) as ClientCoreHost['startRelaySubscription'],
      stop: ((...args: any[]) => (self as any).stop(...args)) as ClientCoreHost['stop'],
      stopRelaySubscription: ((...args: any[]) => (ReceiptControllerOps.stopRelaySubscription as any)(host, ...args)) as ClientCoreHost['stopRelaySubscription'],
      sweepResendableContentDaily: ((...args: any[]) => (LifecycleOps.sweepResendableContentDaily as any)(host, ...args)) as ClientCoreHost['sweepResendableContentDaily'],
      syncBlockedRecipientsToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncBlockedRecipientsToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncBlockedRecipientsToLinkedDevices'],
      syncConfigurationToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncConfigurationToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncConfigurationToLinkedDevices'],
      syncGroup: ((...args: any[]) => (GroupWiringOps.syncGroup as any)(host, ...args)) as ClientCoreHost['syncGroup'],
      syncMediaAttachmentDeleteToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncMediaAttachmentDeleteToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncMediaAttachmentDeleteToLinkedDevices'],
      syncReadToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncReadToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncReadToLinkedDevices'],
      syncRecipientUsernameToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncRecipientUsernameToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncRecipientUsernameToLinkedDevices'],
      syncTaskNotificationAckToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncTaskNotificationAckToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncTaskNotificationAckToLinkedDevices'],
      syncToServer: ((...args: any[]) => (LifecycleOps.syncToServer as any)(host, ...args)) as ClientCoreHost['syncToServer'],
      syncUsernameStateToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncUsernameStateToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncUsernameStateToLinkedDevices'],
      syncVerificationStateToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncVerificationStateToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncVerificationStateToLinkedDevices'],
      syncViewOnceOpenToLinkedDevices: ((...args: any[]) => (LinkedDeviceSyncOps.syncViewOnceOpenToLinkedDevices as any)(host, ...args)) as ClientCoreHost['syncViewOnceOpenToLinkedDevices'],
      updateGroupAccessControl: ((...args: any[]) => (GroupWiringOps.updateGroupAccessControl as any)(host, ...args)) as ClientCoreHost['updateGroupAccessControl'],
      updateGroupDescription: ((...args: any[]) => (GroupWiringOps.updateGroupDescription as any)(host, ...args)) as ClientCoreHost['updateGroupDescription'],
      updateGroupTitle: ((...args: any[]) => (GroupWiringOps.updateGroupTitle as any)(host, ...args)) as ClientCoreHost['updateGroupTitle'],
      uploadAttachment: ((...args: any[]) => (LinkedDeviceSyncOps.uploadAttachment as any)(host, ...args)) as ClientCoreHost['uploadAttachment'],
      waitForStopReceiptSends: ((...args: any[]) => (ReceiptControllerOps.waitForStopReceiptSends as any)(host, ...args)) as ClientCoreHost['waitForStopReceiptSends'],
      withDeferredHooks: ((...args: any[]) => (ReceiptControllerOps.withDeferredHooks as any)(host, ...args)) as ClientCoreHost['withDeferredHooks'],
    };
    return host;
  }
}
