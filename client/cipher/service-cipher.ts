/**
 * SignalProtocolServiceCipher - Cipher coordination for Signal Protocol
 *
 * @layer 1 - API
 *
 * Facade delegating direct outbox, declared-device-set direct send, manual/retry
 * resend, group outbox, sender-key handoffs, session coordination, and sealed
 * transport to focused sibling modules under client/cipher/.
 */

import type { ServiceCipherHost } from './cipher-host';
import * as SessionCoordinatorOps from './session-coordinator';
import * as SealedTransportOps from './sealed-transport';
import * as ManualResendOps from './manual-resend';
import * as DirectOutboxOps from './direct-outbox';
import * as DeclaredDirectOps from './declared-direct';
import * as GroupSendAdapterOps from './group-send-adapter';
import * as SenderKeyHandoffsOps from './sender-key-handoffs';
import * as CipherReceiveOps from './cipher-receive';
import * as CipherSyncOps from './cipher-sync-messages';
import {
  utf8Decode,
} from '../../internal/platform';
import {
  KeyedLock,
} from '../../internal/concurrency/keyed-lock';
import type {
  SignalProtocolRelayServer,
  Envelope,
} from '../../remote/signal-relay/types';
import type {
  SignalProtocolRemoteObjectStore,
} from '../../remote/object-store';
import type {
  SignalProtocolLocalStore,
  ReceiveWorkRecord,
  ReceiveWorkSeed,
} from '../../types';
import type {
  SenderKeyHandoffDevice,
} from '../../types/api';

import type {
  DecryptedEnvelope,
} from '../contracts/event-hooks';
import {
  type SesameManager,
  type SesameMessage,
} from '../../internal/sesame/types';
import {
  defaultSignalProtocolLogger,
  type Logger,
} from '../../logger';
import {
  SenderKeyManager,
  type SenderKeyDistributionMessage,
} from '../../internal/protocol/sender-keys';
import {
  SenderKeyHandoffLedger,
} from '../../internal/protocol/sender-keys/handoff-ledger';
import {
  isGroupId,
  extractGroupId,
} from '../../internal/groups';
import type {
  EndorsementManager,
} from '../groups/endorsement-manager';
import {
  type GroupReceiveEvaluator,
} from '../groups/group-receive-authorization';
import {
  applyVerificationStateSync,
} from '../core/verification-state-sync';
import {
  GroupSenderKeyOperations,
} from '../groups/group-sender-key-operations';
import type {
  PreparedAttachmentUpload,
  SealedReceipt,
  SendOptions,
  SendResult,
} from '../contracts/types';
import {
  type SendTimestampOrigin,
} from '../send/send-timestamp';
import {
  ContentHint,
} from '../../types/messages';
import {
  type BlockedRecipientsSyncInput,
  createDefaultSignalProtocolContentAdapter,
  type ConfigurationSyncInput,
  type GroupContentContext,
  type GroupKeySyncInput,
  type InspectedSignalProtocolContent,
  type MediaAttachmentDeleteSyncInput,
  type ReadSyncEntryInput,
  type RecipientUsernameSyncInput,
  type SignalProtocolContentAdapter,
  type TaskNotificationAckSyncInput,
  type UsernameStateSyncInput,
  type VerificationStateSyncInput,
  type ViewOnceOpenSyncInput,
} from '../contracts/content-adapter';
import * as CryptoUtils from '../../internal/crypto';
import {
  type GroupKeySyncDevice,
} from '../../internal/groups/key-sync-ledger';
import type {
  KnownOwnDevice,
} from '../groups/group-key-sync';
import { type OutgoingIntentEndReport, type RetryResendTarget, type StoredManualResend, type StoredOutgoingDeviceMessage, type StoredOutgoingMessageIntent } from '../../local/store/reliability';

import {
  type BoundedFanOut,
} from '../../internal/concurrency/bounded-fan-out';
import { acquireUntilStopped, createSignalProtocolRelayFanOut, type SignalProtocolRelayWork } from '../signal-relay-wire/signal-relay-work';

import {
  consumeFirstSync,
  type HostedSignalProtocolRelayFirstSyncCallback,
} from '../core/first-sync-bundle';
import {
  type SignalProtocolRelayPostAcceptance,
} from '../signal-relay-wire/signal-relay-acceptance';
import {
  type ManualResendEndReport,
  type SendEndReportMark,
} from '../send/send-deadline';
import {
  type IntentContent,
} from '../send/send-intent-driver';
import {
  SignalProtocolRelayProtocolError,
} from '../send/device-set-reconciliation';

import {
  type ContactProfileStateStore,
} from '../../profile/contact-state';
import {
  attachClientMessageId,
  type OwnDeviceListChange,
  type DevicePostControl,
  type SyncCopyRepair,
  type SealedSenderProvider,
  type SendSessionCallbacks,
  type EndorsementRefresher,
  type GroupSendBarrierChecker,
  type EnvelopeCommitOptions,
  type CommittedContent,
  type EnvelopeCommit,
  type GroupContentDecision,
} from './cipher-contracts';

export {
  RECIPIENT_DEVICE_LIST_FRESH_MILLISECONDS,
  sortEnvelopesForDecryption,
  attachClientMessageId,
  type OwnDeviceListChange,
  type SealedSenderProvider,
  type SessionEstablisher,
  type StaleSessionRefresher,
  type SendSessionCallbacks,
  type ExpiredSessionReplacer,
  type ExpiredSessionReplacement,
  type EndorsementRefresher,
  type GroupSendBarrierChecker,
  type ReceiveCommit,
  type EnvelopeCommitOptions,
  type CommittedSender,
  type CommittedContent,
  type EnvelopeCommit,
  type GroupContentDecision,
} from "./cipher-contracts";

export class SignalProtocolServiceCipher {
  private readonly lock = new KeyedLock();
  private readonly groupSenderKeys: GroupSenderKeyOperations;
  private readonly senderKeyHandoffs: SenderKeyHandoffLedger;
  private sessionCallbacks?: SendSessionCallbacks;
  private readonly recipientDeviceListCheckedAt = new Map<string, number>();
  private sealedSenderProvider?: SealedSenderProvider;
  private sealedSenderDeliveryMode: import('../config').SealedSenderDeliveryMode = 'preferred';
  private sealedSenderIdentifiedFallback?: import('../config').SealedSenderConfig['onIdentifiedFallback'];
  private signalRelayProtocolErrorReporter?: (error: SignalProtocolRelayProtocolError) => Promise<void>;
  private ownDevicesFirstSeen?: (deviceIds: readonly number[]) => void;
  private ownDeviceListChanged?: (change: OwnDeviceListChange) => void;
  private groupKeySyncReceiver?: (
    input: GroupKeySyncInput,
    sender: KnownOwnDevice
  ) => Promise<void>;
  private firstSyncReceiver?: HostedSignalProtocolRelayFirstSyncCallback;
  private contactProfileStateStore?: ContactProfileStateStore;
  private endorsementManager?: EndorsementManager;
  private endorsementManagerResolver?: () => Promise<EndorsementManager | undefined>;
  private endorsementRefresher?: EndorsementRefresher;
  private groupSendBarrierChecker?: GroupSendBarrierChecker;
  private groupReceiveEvaluator?: GroupReceiveEvaluator;
  private groupSecretParamsProvider?: (
    groupId: string
  ) => Promise<import('../../internal/protocol/zk/groups/group-params').GroupSecretParams | null>;
  private groupContextProvider?: (groupId: string) => Promise<GroupContentContext | null>;

  constructor(
    private readonly userId: string,
    private readonly deviceId: number,
    private readonly sesameManager: SesameManager,
    private readonly senderKeyManager: SenderKeyManager,
    private readonly storage: SignalProtocolLocalStore,
    private readonly signalProtocolRelay?: SignalProtocolRelayServer,
    private readonly remoteObjectStore?: SignalProtocolRemoteObjectStore,
    private readonly contentAdapter?: SignalProtocolContentAdapter,
    private readonly logger: Required<Logger> = defaultSignalProtocolLogger,
    private readonly fanOut: BoundedFanOut = createSignalProtocolRelayFanOut()
  ) {
    this.groupSenderKeys = new GroupSenderKeyOperations(storage, userId, deviceId);
    this.senderKeyHandoffs = new SenderKeyHandoffLedger(storage);
  }

  private getResolvedContentAdapter(): SignalProtocolContentAdapter {
    return this.contentAdapter ?? createDefaultSignalProtocolContentAdapter();
  }

  /** The plaintext with no group context, by the resolved content adapter. */
  withoutGroupContext(plaintext: string): string {
    return this.getResolvedContentAdapter().withoutGroupContext(plaintext);
  }

  private getDirectConversationId(recipientUserId: string): string {
    const sortedIds = [this.userId, recipientUserId].sort();
    return `dm:${sortedIds[0]}_${sortedIds[1]}`;
  }

  private buildSentSyncTranscript(
    conversationId: string,
    plaintextBytes: Uint8Array,
    timestamp: number,
    recipientUserId?: string
  ): Uint8Array {
    return this.getResolvedContentAdapter().serializeSentTranscript({
      conversationId,
      serializedContent: plaintextBytes,
      timestamp,
      recipientUserId,
    });
  }

  private encodeLosslessPlaintext(plaintextBytes: Uint8Array): string {
    const text = utf8Decode(plaintextBytes);
    const roundTrip = new TextEncoder().encode(text);

    if (
      roundTrip.length === plaintextBytes.length &&
      roundTrip.every((byte, index) => byte === plaintextBytes[index])
    ) {
      return text;
    }

    return CryptoUtils.bytesToBase64(plaintextBytes);
  }

  private cipherSyncHost(): CipherSyncOps.CipherSyncHost {
    const self = this;
    return {
      userId: this.userId,
      deviceId: this.deviceId,
      lock: this.lock,
      storage: this.storage,
      sesameManager: this.sesameManager,
      signalProtocolRelay: this.signalProtocolRelay,
      logger: this.logger,
      get sessionCallbacks() {
        return self.sessionCallbacks;
      },
      get groupKeySyncReceiver() {
        return self.groupKeySyncReceiver;
      },
      get firstSyncReceiver() {
        return self.firstSyncReceiver;
      },
      getResolvedContentAdapter: () => this.getResolvedContentAdapter(),
      declaresDeviceSets: () => SessionCoordinatorOps.declaresDeviceSets(this.cipherHost),
      localOwnDevices: () => SessionCoordinatorOps.localOwnDevices(this.cipherHost),
      readOwnDeviceList: (sessions, stopSignal) => SessionCoordinatorOps.readOwnDeviceList(this.cipherHost, sessions, stopSignal),
      sendDeclaredSyncPayload: (payloadBytes, timestamp, target) =>
        DeclaredDirectOps.sendDeclaredSyncPayload(this.cipherHost, payloadBytes, timestamp, target),
      sendPhase: (messages, task, phase, stopSignal) =>
        SealedTransportOps.sendPhase(this.cipherHost, messages, task, phase, stopSignal),
      postToSignalProtocolRelay: (send, sealed, control) =>
        SealedTransportOps.postToSignalProtocolRelay(this.cipherHost, send, sealed, control),
      inRepairTurn: (userId, operation) => SessionCoordinatorOps.inRepairTurn(this.cipherHost, userId, operation),
      archiveDeviceSession: (userId, deviceId, stopSignal) =>
        SessionCoordinatorOps.archiveDeviceSession(this.cipherHost, userId, deviceId, stopSignal),
      postSyncCopy: (signalProtocolRelay, message, control) =>
        this.postSyncCopy(signalProtocolRelay, message, control),
    };
  }

  private async prepareStoredSyncMessage(
    message: SesameMessage,
    clientMessageId?: string
  ): Promise<StoredOutgoingDeviceMessage> {
    return CipherSyncOps.prepareStoredSyncMessage(this.cipherSyncHost(), message, clientMessageId);
  }

  private async postSyncMessage(
    signalProtocolRelay: SignalProtocolRelayServer,
    message: StoredOutgoingDeviceMessage,
    control: DevicePostControl,
    repair: SyncCopyRepair,
    gate?: (postMessageId: string | undefined) => () => Promise<void>
  ): Promise<SignalProtocolRelayPostAcceptance | undefined> {
    return CipherSyncOps.postSyncMessage(
      this.cipherSyncHost(),
      signalProtocolRelay,
      message,
      control,
      repair,
      gate
    );
  }

  private async postSyncCopy(
    signalProtocolRelay: SignalProtocolRelayServer,
    message: StoredOutgoingDeviceMessage,
    control: DevicePostControl
  ): Promise<SignalProtocolRelayPostAcceptance> {
    return CipherSyncOps.postSyncCopy(this.cipherSyncHost(), signalProtocolRelay, message, control);
  }

  /**
   * The other own devices that have a local device record not marked
   * removed, each with the registration of its current session when the
   * session names one.
   */
  async localOwnSyncDevices(): Promise<Array<{ deviceId: number; registrationId?: number }>> {
    return CipherSyncOps.localOwnSyncDevices(this.cipherSyncHost());
  }

  /**
   * Post the key of one managed group to the other own devices, through
   * the identified sync copy path.
   */
  async sendGroupKeySyncToLocalOtherDevices(
    input: GroupKeySyncInput,
    deviceIds?: readonly number[],
    stopSignal?: AbortSignal
  ): Promise<GroupKeySyncDevice[]> {
    return CipherSyncOps.sendGroupKeySyncToLocalOtherDevices(
      this.cipherSyncHost(),
      input,
      deviceIds,
      stopSignal
    );
  }

  /**
   * Send a serialized first sync to one listed own device (wire contract
   * section 11.4).
   */
  async sendFirstSyncToOwnDevice(
    payloadBytes: Uint8Array,
    deviceId: number,
    timestamp: number,
    options: {
      readonly stopSignal?: AbortSignal;
      readonly checkCopy?: (copy: StoredOutgoingDeviceMessage) => void;
    } = {}
  ): Promise<'accepted' | 'unlisted' | 'not-accepted'> {
    return CipherSyncOps.sendFirstSyncToOwnDevice(
      this.cipherSyncHost(),
      payloadBytes,
      deviceId,
      timestamp,
      options
    );
  }

  async sendReadSyncToLocalOtherDevices(entries: ReadSyncEntryInput[]): Promise<void> {
    if (entries.length === 0) return;
    const timestamp = Date.now();
    const payloadBytes = this.getResolvedContentAdapter().serializeReadSync(entries);
    await CipherSyncOps.sendSyncPayloadToLocalOtherDevices(
      this.cipherSyncHost(),
      payloadBytes,
      timestamp
    );
  }

  async sendViewOnceOpenSyncToLocalOtherDevices(entry: ViewOnceOpenSyncInput): Promise<void> {
    const timestamp = Date.now();
    const payloadBytes = this.getResolvedContentAdapter().serializeViewOnceOpenSync(entry);
    await CipherSyncOps.sendSyncPayloadToLocalOtherDevices(
      this.cipherSyncHost(),
      payloadBytes,
      timestamp
    );
  }

  async sendMediaAttachmentDeleteSyncToLocalOtherDevices(
    entry: MediaAttachmentDeleteSyncInput
  ): Promise<void> {
    await CipherSyncOps.sendCheckedTimestampSyncPayload(
      this.cipherSyncHost(),
      entry.deletedAt,
      (adapter) => adapter.serializeMediaAttachmentDeleteSync(entry)
    );
  }

  async sendConfigurationSyncToLocalOtherDevices(
    configuration: ConfigurationSyncInput
  ): Promise<void> {
    const timestamp = Date.now();
    const payloadBytes = this.getResolvedContentAdapter().serializeConfigurationSync(configuration);
    await CipherSyncOps.sendSyncPayloadToLocalOtherDevices(
      this.cipherSyncHost(),
      payloadBytes,
      timestamp
    );
  }

  async sendUsernameStateSyncToLocalOtherDevices(
    usernameState: UsernameStateSyncInput
  ): Promise<void> {
    const timestamp = Date.now();
    const payloadBytes = this.getResolvedContentAdapter().serializeUsernameStateSync(usernameState);
    await CipherSyncOps.sendSyncPayloadToLocalOtherDevices(
      this.cipherSyncHost(),
      payloadBytes,
      timestamp
    );
  }

  async sendRecipientUsernameSyncToLocalOtherDevices(
    recipientUsername: RecipientUsernameSyncInput
  ): Promise<void> {
    await CipherSyncOps.sendCheckedTimestampSyncPayload(
      this.cipherSyncHost(),
      recipientUsername.learnedAt,
      (adapter) => adapter.serializeRecipientUsernameSync(recipientUsername)
    );
  }

  async sendVerificationStateSyncToLocalOtherDevices(
    verificationState: VerificationStateSyncInput
  ): Promise<void> {
    await CipherSyncOps.sendCheckedTimestampSyncPayload(
      this.cipherSyncHost(),
      verificationState.changedAt,
      (adapter) => adapter.serializeVerificationStateSync(verificationState)
    );
  }

  async sendTaskNotificationAckSyncToLocalOtherDevices(
    ack: TaskNotificationAckSyncInput
  ): Promise<void> {
    await CipherSyncOps.sendCheckedTimestampSyncPayload(
      this.cipherSyncHost(),
      ack.acknowledgedAt,
      (adapter) => adapter.serializeTaskNotificationAckSync(ack)
    );
  }

  async sendBlockedRecipientsSyncToLocalOtherDevices(
    blocked: BlockedRecipientsSyncInput
  ): Promise<void> {
    await CipherSyncOps.sendCheckedTimestampSyncPayload(
      this.cipherSyncHost(),
      blocked.syncedAt,
      (adapter) => adapter.serializeBlockedRecipientsSync(blocked)
    );
  }

  /**
   * Set the session callbacks of a send that passes none
   * Called by SignalProtocolClient after construction to inject session establishment logic
   *
   * The stale-session refresher runs when the server returns STALE_DEVICE
   * errors (device reinstalled).
   */
  setSessionCallbacks(callbacks: SendSessionCallbacks): void {
    this.sessionCallbacks = callbacks;
  }

  /**
   * Set the sealed sender provider callback
   * Called by SignalProtocolClient after construction to inject sealed sender support.
   *
   * Provides the sender certificate and identity key needed for sealing messages.
   */
  setSealedSenderProvider(provider: SealedSenderProvider): void {
    this.sealedSenderProvider = provider;
  }

  setSealedSenderDeliveryMode(mode: import('../config').SealedSenderDeliveryMode): void {
    this.sealedSenderDeliveryMode = mode;
  }

  setSealedSenderIdentifiedFallback(
    callback: NonNullable<import('../config').SealedSenderConfig['onIdentifiedFallback']>
  ): void {
    this.sealedSenderIdentifiedFallback = callback;
  }

  /**
   * Set the reporter of a protocol error that no send result carries.
   * Called by SignalProtocolClient after construction. A sync payload has no
   * send result, so the reporter gives its error to the app.
   */
  setRelayProtocolErrorReporter(report: (error: SignalProtocolRelayProtocolError) => Promise<void>): void {
    this.signalRelayProtocolErrorReporter = report;
  }

  /**
   * Set the listener of own devices that this device sees for the first
   * time: a listed own device that gets its first device record from an own
   * device list read, or an own device that a declared-phase repair starts a
   * session with as a missing device. The listener runs after the read or
   * the repair, and must not send in the turn of the send that saw the
   * device. Called by SignalProtocolClient after construction.
   */
  setOwnDevicesFirstSeenListener(listener: (deviceIds: readonly number[]) => void): void {
    this.ownDevicesFirstSeen = listener;
  }

  /**
   * Set the listener of own device list changes. An own device list read
   * and an own repair call it once when they add or remove an own device
   * record. The baseline is the stored device record of this account, so a
   * restart does not hide a change. `undefined` removes the listener.
   */
  setOwnDeviceListListener(listener: ((change: OwnDeviceListChange) => void) | undefined): void {
    this.ownDeviceListChanged = listener;
  }

  /** Read the own device list once, as a send does, and reconcile the records. */
  async refreshOwnDeviceList(stopSignal: AbortSignal | undefined): Promise<void> {
    return SessionCoordinatorOps.refreshOwnDeviceList(this.cipherHost, stopSignal);
  }

  setContactProfileStateStore(store: ContactProfileStateStore): void {
    this.contactProfileStateStore = store;
  }

  /**
   * Set the endorsement manager for group send endorsement-based auth.
   *
   * When set, group messages will prefer endorsement tokens over UAK-based
   * sealed sender. This avoids needing the recipient's profile key for
   * group messages and provides stronger group membership verification.
   *
   */
  setEndorsementManager(manager: EndorsementManager, resolve?: () => Promise<EndorsementManager | undefined>): void {
    this.endorsementManager = manager;
    this.endorsementManagerResolver = resolve;
  }

  /**
   * Set the endorsement refresher callback.
   *
   * Called before V2 multi-recipient sends when endorsements are missing or
   * expiring soon. The implementation fetches endorsements from the server
   * and caches them via EndorsementManager.
   *
   */
  setEndorsementRefresher(refresher: EndorsementRefresher): void {
    this.endorsementRefresher = refresher;
  }

  /** Enforce the group-system C7 barrier at the sender-key send boundary. */
  setGroupSendBarrierChecker(checker: GroupSendBarrierChecker): void {
    this.groupSendBarrierChecker = checker;
  }

  /**
   * Set the group secret params provider callback.
   *
   * Required for endorsement-based sealed sender in groups. The provider
   * looks up GroupSecretParams from the local database for a given group ID.
   *
   * @param provider - Async callback returning GroupSecretParams or null
   */
  setGroupSecretParamsProvider(
    provider: (
      groupId: string
    ) => Promise<import('../../internal/protocol/zk/groups/group-params').GroupSecretParams | null>
  ): void {
    this.groupSecretParamsProvider = provider;
  }

  /**
   * Set the provider of the group context that each new send to a managed
   * group carries. It answers null for a group with no master key.
   */
  setGroupContextProvider(
    provider: (groupId: string) => Promise<GroupContentContext | null>
  ): void {
    this.groupContextProvider = provider;
  }

  // ============================================================================
  // Public API
  // ============================================================================

  /**
   * Decide on received managed-group content against verified group state.
   * Without an evaluator, managed-group content is refused.
   */
  setGroupReceiveEvaluator(evaluate: GroupReceiveEvaluator): void {
    this.groupReceiveEvaluator = evaluate;
  }

  /**
   * Apply the group master key of a `GroupKeySync` from an own device. The
   * receiver gets the sending own device with the registration of its
   * session, when the session names one. Without a receiver, a
   * `GroupKeySync` is consumed and writes nothing: a device without
   * `config.groups` drops the sync, the sender does not send it again, and
   * that device gets the key only from group traffic.
   */
  setGroupKeySyncReceiver(
    receive: (input: GroupKeySyncInput, sender: KnownOwnDevice) => Promise<void>
  ): void {
    this.groupKeySyncReceiver = receive;
  }

  /**
   * Consume committed content that carries a `GroupKeySync`.
   * `processIncomingEnvelope`, the Relay subscription and the receive queue
   * call this method, so they never give that content to the application.
   * `decryptEnvelope` and the raw decrypt methods `receive`,
   * `decryptMessage` and `decryptMessages` do not call it. They return the
   * sync unapplied, master key included. The commit and `restoreCommitted`
   * already refused a sync from another account, so the content comes from
   * an own device.
   *
   * The receiver gets only a 32-byte master key and a non-negative safe
   * integer revision, as a group context must carry. A custom content
   * adapter can give other values. Such a sync is consumed, writes nothing,
   * and logs a warning.
   *
   * @returns True when the content is a `GroupKeySync`, which the caller
   *   then completes with no delivery. False for other content.
   */
  async consumeGroupKeySync(content: CommittedContent): Promise<boolean> {
    return CipherSyncOps.consumeGroupKeySyncContent(this.cipherSyncHost(), content);
  }

  /**
   * Set the callback that applies a first-sync bundle from device 1. Set it
   * before the first receive, so no first sync arrives without it.
   */
  setFirstSyncReceiver(receive: HostedSignalProtocolRelayFirstSyncCallback | undefined): void {
    this.firstSyncReceiver = receive;
  }

  async consumeFirstSync(
    content: CommittedContent,
    work?: SignalProtocolRelayWork
  ): Promise<boolean> {
    return CipherSyncOps.consumeFirstSyncContent(this.cipherSyncHost(), content, work);
  }

  async applyVerificationStateSync(content: CommittedContent): Promise<void> {
    return CipherSyncOps.applyVerificationStateSyncContent(this.cipherSyncHost(), content);
  }

  /**
   * Decrypt incoming envelope - routes to appropriate cipher
   *
   * Routes based on envelope type:
   * - sender_key → Group cipher (Sender Keys)
   * - otherwise → Pairwise cipher (SESAME/Double Ratchet)
   *
   * The decrypt commits no receive record. It installs a distribution that
   * the content carries, and it runs the group decision of managed-group
   * content before it returns, as `commitEnvelope`, `decideGroupContent`,
   * and `decryptedEnvelopeOf` tell.
   *
   * @param envelope - Encrypted envelope from relay
   * @param sealedSenderConfig - The trust roots of an unidentified_sender envelope
   * @param stopSignal - When it aborts while the decrypt waits for a lock,
   *   the decrypt throws SignalProtocolRelayWorkStopped
   * @returns Decrypted envelope ready for ContentManager
   * @throws {EncryptionError} DECRYPTION_FAILED if decryption fails
   * @throws {SealedRetryRequestReceived} for a seal that holds a retry request
   *
   * @see https://signal.org/docs/specifications/sesame/
   */
  async decrypt(
    envelope: Envelope,
    sealedSenderConfig?: import('../config').SealedSenderConfig,
    stopSignal?: AbortSignal
  ): Promise<DecryptedEnvelope> {
    const commit = await this.commitEnvelope(envelope, {
      ...(sealedSenderConfig !== undefined && { sealedSender: sealedSenderConfig }),
      ...(stopSignal !== undefined && { stopSignal }),
    });
    if (commit.kind === 'denied') throw commit.error;
    if (commit.kind !== 'committed') {
      throw new Error(`A decrypt with no receive record cannot end ${commit.kind}`);
    }
    const decision = await this.decideGroupContent(commit.content);
    if (decision.kind !== 'authorized') throw decision.error;
    return this.decryptedEnvelopeOf(commit.content, decision.groupId);
  }

  /**
   * Decrypt one envelope and commit its receive record in the same store
   * transaction as the ratchet step. Then check the content and install a
   * distribution that it carries. The group decision does not run here.
   *
   * With `work`, the commit first reads the record of `work.workId`. A
   * record that holds plaintext is a redelivery: the commit reuses the
   * plaintext, spends no ratchet step, and installs the distribution of a
   * Relay record again. A caller record installs nothing.
   * A record that holds no plaintext ends `settled`. With no record, the
   * admission of `work` runs the decrypt, so a full queue ends `refused`
   * with nothing decrypted. A check that fails after the commit ends
   * `denied`, because the ratchet step is spent.
   *
   * @throws {EncryptionError} when the decrypt fails. Nothing is committed.
   * @throws {SealedRetryRequestReceived} for a seal that holds a retry request
   */
  async commitEnvelope(
    envelope: Envelope,
    options: EnvelopeCommitOptions = {}
  ): Promise<EnvelopeCommit> {
    return CipherReceiveOps.commitEnvelopeAt(this.cipherReceiveHost(), envelope, false, options);
  }

  private cipherReceiveHost(): CipherReceiveOps.CipherReceiveHost {
    const self = this;
    return {
      userId: this.userId,
      deviceId: this.deviceId,
      lock: this.lock,
      storage: this.storage,
      sesameManager: this.sesameManager,
      senderKeyManager: this.senderKeyManager,
      groupSenderKeys: this.groupSenderKeys,
      logger: this.logger,
      get groupReceiveEvaluator() {
        return self.groupReceiveEvaluator;
      },
      getResolvedContentAdapter: () => this.getResolvedContentAdapter(),
      getDirectConversationId: (otherUserId) => this.getDirectConversationId(otherUserId),
      encodeLosslessPlaintext: (bytes) => this.encodeLosslessPlaintext(bytes),
      installDistribution: (senderUserId, senderDeviceId, distribution, stopSignal) =>
        this.installDistribution(senderUserId, senderDeviceId, distribution, stopSignal),
      decryptPairwise: ((...args: any[]) => (self as any).decryptPairwise(...args)) as ServiceCipherHost['decryptPairwise'],
    };
  }

  private toSesameMessage(envelope: Envelope): SesameMessage {
    return CipherReceiveOps.toSesameMessage(this.cipherReceiveHost(), envelope);
  }

  /**
   * The committed content of a stored receive record, for the receive queue
   * after the release of the record and for a helper receive. It decrypts nothing.
   *
   * @param record - A record that holds plaintext and its sender.
   * @param stopSignal - Stops the wait for the sender key lock.
   * @returns `committed` with the content, or `denied` when a check fails
   */
  async restoreCommitted(
    record: ReceiveWorkRecord,
    stopSignal?: AbortSignal
  ): Promise<Extract<EnvelopeCommit, { kind: 'committed' | 'denied' }>> {
    return CipherReceiveOps.restoreCommittedRecord(this.cipherReceiveHost(), record, stopSignal);
  }

  /**
   * Install an authenticated distribution. A copy of an installed
   * distribution changes nothing while its key is the current state or a
   * kept previous state, so a replay of the install is safe. A copy of a key
   * that is neither installs again as the current state, and when the
   * record already holds 5 states, the oldest state goes.
   *
   * @returns The raw group of the distribution
   */
  async installDistribution(
    senderUserId: string,
    senderDeviceId: number,
    distribution: NonNullable<InspectedSignalProtocolContent['senderKeyDistribution']>,
    stopSignal?: AbortSignal
  ): Promise<string> {
    return this.groupSenderKeys.run(
      distribution.groupId,
      async (rawGroupId) => {
        await this.senderKeyManager.processSenderKeyDistribution(
          rawGroupId,
          senderUserId,
          senderDeviceId,
          distribution.distribution
        );
        return rawGroupId;
      },
      stopSignal
    );
  }

  /**
   * Decide on committed managed-group content against verified group state.
   * Content that names no managed group and carries no context needs no
   * decision.
   *
   * @returns `authorized` with the group of the content, or null for content
   *   of no group. `denied` with the refusal. `unavailable` with the raw
   *   group whose state must update first.
   */
  async decideGroupContent(content: CommittedContent): Promise<GroupContentDecision> {
    return CipherReceiveOps.decideCommittedGroupContent(this.cipherReceiveHost(), content);
  }

  /**
   * The envelope that the application gets for authorized content.
   *
   * @param resolvedGroupId - The group of the content, from `decideGroupContent`
   */
  decryptedEnvelopeOf(content: CommittedContent, resolvedGroupId: string | null): DecryptedEnvelope {
    return CipherReceiveOps.buildDecryptedEnvelope(
      this.cipherReceiveHost(),
      content,
      resolvedGroupId
    );
  }

  /**
   * Encrypt outgoing message - routes based on recipient type
   *
   * Routes based on recipientId:
   * - Group ID (prefixed) → encryptToGroup (Sender Keys)
   * - Binary content with mimeType → encryptBlob (two-layer encryption)
   * - User ID → encryptToUser (SESAME)
   *
   * @param recipientId - User ID or group ID (groups use the package group ID prefix)
   * @param content - Uint8Array bytes to encrypt and send
   * @param options - Optional send options (mimeType for binary content, etc.)
   * @param sessions - Session callbacks of this send. Default: the callbacks
   *   that setSessionCallbacks set
   * @param stopSignal - The stop signal of the relay work that sends. When it
   *   aborts while the send waits for the recipient's lock, the send throws
   *   SignalProtocolRelayWorkStopped. Default: none, and the send waits
   * @returns SendResult with messageId, timestamp, and device count
   *
   * @see https://signal.org/docs/specifications/sesame/
   */
  async encrypt(
    recipientId: string,
    content: Uint8Array,
    options?: SendOptions,
    sessions = this.sessionCallbacks,
    stopSignal?: AbortSignal
  ): Promise<SendResult> {
    const clientMessageId = options?.clientMessageId ?? (await CryptoUtils.generateUuidV4());
    // The client entry can mark the origin of the timestamp and give the end
    // report of the call. The public type of the options leaves both marks
    // out, and the spread keeps their symbol keys.
    const durableOptions: SendOptions &
      SendTimestampOrigin &
      SendEndReportMark & { clientMessageId: string } = {
      ...(options as (SendOptions & SendTimestampOrigin & SendEndReportMark) | undefined),
      clientMessageId,
    };
    const encrypt = async () => {
      if (durableOptions.isBinary) {
        return SealedTransportOps.encryptBinaryAttachment(this.cipherHost, 
          recipientId,
          content,
          durableOptions,
          sessions,
          stopSignal
        );
      }
      if (isGroupId(recipientId)) {
        return this.encryptToGroup(recipientId, content, durableOptions, sessions, stopSignal);
      }
      return DirectOutboxOps.encryptToUser(this.cipherHost, recipientId, content, durableOptions, sessions, stopSignal);
    };

    try {
      // This lock keeps the sends to one recipient in order, also across an
      // attachment upload. A group send takes the group's Sender Key lock
      // only in encryptToGroup, so a receive does not wait for an upload.
      const orderKey = isGroupId(recipientId) ? extractGroupId(recipientId) : recipientId;
      return await acquireUntilStopped(this.lock, `encrypt:${orderKey}`, encrypt, stopSignal);
    } catch (error) {
      throw attachClientMessageId(error, clientMessageId);
    }
  }

  /**
   * Encrypt content for one device of a user and post it to that device only.
   * The send makes no outbox intent and no sent-sync transcript. A retry
   * resend uses it: the retry request is the durable job, and only the device
   * that asked gets the message again. The post uses the sealed-sender
   * context of a direct send to the user.
   *
   * With a retry target, the resend stores its encryption under the device
   * and the failed envelope ID. The resend carries the attempt number of
   * the request that it answers, from the request envelope ID. Its client
   * message ID is `<retryId>:resend` or `<retryId>:null`, with
   * `:<attempt>` from attempt 2. A call for the request envelope and the
   * kind of the stored record posts the stored bytes with their epoch
   * again, and does not encrypt: that is the sender's own retry of a post
   * that did not complete. A call for another request envelope or kind
   * encrypts once under its own attempt ID, replaces the record in one
   * write, and posts it. A call whose stored bytes the Relay refuses with
   * OPERATION_EXPIRED marks the record acceptance-unknown and posts
   * nothing more under that ID. A later call for that attempt and kind
   * finds the mark and posts nothing. A RETRY_CONFLICT answer to a post, or a
   * DELIVERY_ALREADY_ACCEPTED answer under protocol version 2, means that the
   * Relay holds an earlier encryption under this ID, so the answer is
   * complete. Nothing deletes the record before
   * `RELIABILITY_RECORD_TTL_MS`.
   *
   * @param recipientUserId - The user of the device
   * @param recipientDeviceId - The device that gets the message
   * @param content - The plaintext to encrypt. Null when the plaintext is
   *   gone: then only a stored attempt can post
   * @param options - The client timestamp and the content hint of the
   *   message, and the retry request that a retry resend answers. Without a
   *   retry target, the client message ID is a new UUID and nothing is
   *   stored. The timestamp goes in the envelope. With `senderKeyHandoff`,
   *   the content carries that own sender key of the raw group: each
   *   encryption keeps the key, and when the Relay accepts the bytes, the
   *   send records a handoff row of the key that they carry. A post that the
   *   Relay answers with RETRY_CONFLICT, or with DELIVERY_ALREADY_ACCEPTED
   *   under protocol version 2, records no row, because the Relay holds an
   *   earlier encryption
   * @param stopSignal - The stop signal of the relay work that sends. When it
   *   aborts while the send waits for the recipient's lock, the send throws
   *   SignalProtocolRelayWorkStopped
   * @returns False when the content is null and no stored bytes posted in
   *   this call. True when the stored bytes posted, or when content exists
   *   and the stored attempt has unknown acceptance. Then nothing posts
   * @throws Error when the request envelope ID is not a retry request of
   *   the retry ID. Nothing is posted
   */
    async resendToDevice(
    recipientUserId: string,
    recipientDeviceId: number,
    content: string | null,
    options: {
      timestamp: number;
      contentHint?: ContentHint;
      retry?: RetryResendTarget;
      senderKeyHandoff?: { groupId: string; senderKeyId: string; generation: number };
    },
    stopSignal?: AbortSignal
  ): Promise<boolean> {
    return ManualResendOps.resendToDevice(this.cipherHost, recipientUserId, recipientDeviceId, content, options, stopSignal);
  }

  /**
   * The group of the group send that this client sent to the user at this
   * client timestamp, if any. A retry request names the failed message by
   * its timestamp, and the pre-messages of a group send have the timestamp
   * of the send. The members of a send name only its recipients. They are
   * never a source of current membership.
   */
    async findSentGroupId(
    recipientUserId: string,
    clientTimestamp: number
  ): Promise<string | undefined> {
    return SenderKeyHandoffsOps.findSentGroupId(this.cipherHost, recipientUserId, clientTimestamp);
  }

  /**
   * The current sender-key distribution of this device for a group, at the
   * current chain index, or null when the device has no sender key for the
   * group. It is read in the group operation, so no send or rotation of the
   * group runs at the same time.
   */
    async currentGroupDistribution(
    groupId: string,
    stopSignal?: AbortSignal
  ): Promise<{ groupId: string; distribution: SenderKeyDistributionMessage } | null> {
    return SenderKeyHandoffsOps.currentGroupDistribution(this.cipherHost, groupId, stopSignal);
  }

  /**
   * Encrypt and upload attachment data without sending a standalone message.
   */
  async uploadAttachment(
    data: Uint8Array,
    options: SendOptions & { mimeType: string }
  ): Promise<PreparedAttachmentUpload> {
    const lockKey = `attachment-upload:${options.mimeType}`;
    return this.lock.acquire(lockKey, async () => SealedTransportOps.prepareAttachmentUpload(this.cipherHost, data, options));
  }

  // ============================================================================
  // PRIVATE - Decryption
  // ============================================================================

  /**
   * Archive the session with one device, for the session reset of a retry
   * request that ended as `posting-deadline`.
   *
   * The archive takes the decrypt lock of the device first, so each decrypt
   * from the device in progress ends before it, and a decrypt that starts
   * later reads the archived state. Under the device locks of the session
   * manager, it then archives the session in the protocol store and in the
   * device record. The next send to the user reads its device list again
   * and starts a new session with the device.
   *
   * @param stopSignal - When it aborts while the archive waits for the
   *   decrypt lock, nothing is archived and the call throws SignalProtocolRelayWorkStopped
   */
    async archiveDeviceSession(
    userId: string,
    deviceId: number,
    stopSignal?: AbortSignal
  ): Promise<void> {
    return SessionCoordinatorOps.archiveDeviceSession(this.cipherHost, userId, deviceId, stopSignal);
  }

  /**
   * Decrypt a pairwise message via SESAME
   *
   * Public for use by DefaultSignalProtocolClient.receive() which takes raw SesameMessage.
   *
   * @throws {EncryptionError} DECRYPTION_FAILED if decryption fails
   */
  async decryptPairwise(sesameMessage: SesameMessage, seed?: ReceiveWorkSeed): Promise<string> {
    return SessionCoordinatorOps.decryptPairwise(this.cipherHost, sesameMessage, seed);
  }

  /**
   * End an open intent whose posting deadline has passed, with the class that
   * its stored progress gives, and post nothing. The SDK send driver calls it.
   * Under the intent lock, the call reads the intent again. An intent that is
   * gone, ended, completed or not yet due stays as it is. Past the deadline,
   * the stored progress gives no end only when the Relay accepted each
   * recipient destination: the call then completes the intent from its
   * stored progress, with `syncPending` when a sync copy is not accepted. With
   * `report`, the end write or the completion write records the end in it.
   */
    async endPastDeadlineIntent(
    clientMessageId: string,
    report?: OutgoingIntentEndReport
  ): Promise<void> {
    return DirectOutboxOps.endPastDeadlineIntent(this.cipherHost, clientMessageId, report);
  }

  /**
   * Post a manual resend of a send that ended at its posting deadline
   * without acceptance (`resendMessage`). Only an intent with `outcome` and
   * no `result` takes one.
   *
   * - With no open resend, the call stores a new one. Its message ID is
   *   `<clientMessageId>:manual:N`, N from 1. One clock read gives its
   *   `createdAt` and its operation epoch, and its posting deadline is 24
   *   hours later. It encrypts `content` again for each recipient device
   *   that no post of the send or of an earlier resend got accepted, with
   *   the client timestamp of the send in the content. Logged bytes of a
   *   group send carry the group context of the send and post as they are.
   *   Other content of a group intent takes the current group context.
   * - An open resend posts again under its stored epoch and bytes, and the
   *   call ignores `content`. At or after its deadline, it ends from its
   *   stored progress and posts nothing.
   *
   * The resend ends with its result when the Relay accepts each of its
   * devices, or with its class (contract §3.4) when it is due. A
   * RETRY_CONFLICT under the manual message ID, or a version 2
   * DELIVERY_ALREADY_ACCEPTED, is the resend's own earlier post, so it counts
   * as accepted. The end write fills `report`.
   *
   * @throws Error when the send is missing, open, completed, or accepted by
   *   each recipient device. Nothing is posted
   */
    async resendOutgoingMessage(
    clientMessageId: string,
    content: IntentContent | undefined,
    options: { stopSignal?: AbortSignal; report?: ManualResendEndReport } = {}
  ): Promise<SendResult> {
    return ManualResendOps.resendOutgoingMessage(this.cipherHost, clientMessageId, content, options);
  }

  /**
   * Post the open manual resend of an ended intent again for the SDK send
   * driver, as `resendOutgoingMessage` does with no content. When the intent
   * has no open resend under the intent lock, for example because a
   * `resendMessage` call ended it after the driver listed it, the call posts
   * nothing and fills nothing in `report`.
   */
    async replayManualResend(
    clientMessageId: string,
    options: { stopSignal?: AbortSignal; report: ManualResendEndReport }
  ): Promise<void> {
    return ManualResendOps.replayManualResend(this.cipherHost, clientMessageId, options);
  }

  /**
   * End an open manual resend whose posting deadline has passed, from its
   * stored progress, and post nothing. The SDK send driver calls it. Under
   * the intent lock, the call reads the intent again.
   *
   * @returns The intent and the ended resend, or undefined when the resend
   *   is gone, ended or not yet due
   */
    async endPastDeadlineManualResend(
    clientMessageId: string,
    manualMessageId: string
  ): Promise<{ intent: StoredOutgoingMessageIntent; resend: StoredManualResend } | undefined> {
    return ManualResendOps.endPastDeadlineManualResend(this.cipherHost, clientMessageId, manualMessageId);
  }

  /**
   * Delete the sender-key handoff rows of one device in one group, so the
   * next send gives the current key to that device. True when a row was
   * deleted. The caller runs it in the sender-key turn of the group.
   */
    invalidateSenderKeyHandoff(groupId: string, device: SenderKeyHandoffDevice): Promise<boolean> {
    return SenderKeyHandoffsOps.invalidateSenderKeyHandoff(this.cipherHost, groupId, device);
  }

  /**
   * Delete the sender-key handoff rows of every device of one account in
   * every group. True when a row was deleted.
   */
    invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean> {
    return SenderKeyHandoffsOps.invalidateAccountSenderKeyHandoffs(this.cipherHost, userId);
  }

  /**
   * Delete the sender-key handoff rows that no current own key covers: every
   * row of a group with no own sender key, and each row whose senderKeyId is
   * not the current one. Each group runs in its own sender-key turn.
   *
   * @returns The count of deleted rows.
   */
    sweepSenderKeyHandoffs(): Promise<number> {
    return SenderKeyHandoffsOps.sweepSenderKeyHandoffs(this.cipherHost);
  }

  /**
   * Seal an encrypted delivery receipt for anonymous delivery. A receipt
   * follows the sealed sender delivery mode of a message. Resolves to
   * undefined when the receipt goes identified: sealed sender is disabled,
   * or it is preferred and the relay has no anonymous delivery or this
   * client knows no access key of the recipient. In `'required'` mode a
   * receipt that cannot be sealed throws `SEALED_SENDER_REQUIRED`, and the
   * sealed receipt permits no identified fallback. A receipt never uses a
   * group send endorsement.
   */
    async sealReceipt(
    recipientUserId: string,
    recipientDeviceId: number,
    ciphertextBase64: string
  ): Promise<SealedReceipt | undefined> {
    return SealedTransportOps.sealReceipt(this.cipherHost, recipientUserId, recipientDeviceId, ciphertextBase64);
  }

  /**
   * Seal a retry request for anonymous delivery. The seal holds the payload
   * of the identified envelope as `PLAINTEXT_CONTENT`, and the certificate in
   * the seal names the requester. A retry request follows the sealed sender
   * delivery mode, as a receipt does. Resolves to undefined when the request
   * goes identified: sealed sender is disabled, or it is preferred and the
   * relay has no anonymous delivery or this client knows no access key of
   * the recipient. In `'required'` mode a request that cannot be sealed
   * throws `SEALED_SENDER_REQUIRED`, and the sealed request permits no
   * identified fallback. A retry request never uses a group send
   * endorsement.
   */
    async sealRetryRequest(
    recipientUserId: string,
    recipientDeviceId: number,
    payloadBase64: string
  ): Promise<SealedReceipt | undefined> {
    return SealedTransportOps.sealRetryRequest(this.cipherHost, recipientUserId, recipientDeviceId, payloadBase64);
  }

  /**
   * The registration ID of the current session with one device. A receipt
   * and a retry request name it, in the sealed body and on the identified
   * envelope, so the Relay refuses the post to a reinstalled device.
   * Undefined when this client has no session with the device.
   */
    recipientRegistrationId(userId: string, deviceId: number): Promise<number | undefined> {
    return SealedTransportOps.recipientRegistrationId(this.cipherHost, userId, deviceId);
  }

  private encryptResend(...args: any[]): any { return (ManualResendOps.encryptResend as (...a: any[]) => any)(this.cipherHost, ...args); }
  private prepareDirectSyncMessages(...args: any[]): any { return (DirectOutboxOps.prepareDirectSyncMessages as (...a: any[]) => any)(this.cipherHost, ...args); }
  private repairRejectedDirectDeviceMessageInTurn(...args: any[]): any { return (DirectOutboxOps.repairRejectedDirectDeviceMessageInTurn as (...a: any[]) => any)(this.cipherHost, ...args); }
  private contentWithGroupContext(...args: any[]): any { return (GroupSendAdapterOps.contentWithGroupContext as (...a: any[]) => any)(this.cipherHost, ...args); }
  private encryptToGroup(...args: any[]): any { return (GroupSendAdapterOps.encryptToGroup as (...a: any[]) => any)(this.cipherHost, ...args); }
  private prepareStoredGroupDeviceMessage(...args: any[]): any { return (GroupSendAdapterOps.prepareStoredGroupDeviceMessage as (...a: any[]) => any)(this.cipherHost, ...args); }
  private refreshGroupSendEndorsements(...args: any[]): any { return (GroupSendAdapterOps.refreshGroupSendEndorsements as (...a: any[]) => any)(this.cipherHost, ...args); }
  private resolveGroupSendAuthorization(...args: any[]): any { return (GroupSendAdapterOps.resolveGroupSendAuthorization as (...a: any[]) => any)(this.cipherHost, ...args); }
  private recordSenderKeyHandoff(...args: any[]): any { return (SenderKeyHandoffsOps.recordSenderKeyHandoff as (...a: any[]) => any)(this.cipherHost, ...args); }

  private get cipherHost(): ServiceCipherHost {
    const self = this;
    const host: ServiceCipherHost = {
      refreshGroupSendEndorsements: ((...args: any[]) => (self as any).refreshGroupSendEndorsements(...args)) as ServiceCipherHost['refreshGroupSendEndorsements'],
      prepareStoredGroupDeviceMessage: ((...args: any[]) => (self as any).prepareStoredGroupDeviceMessage(...args)) as ServiceCipherHost['prepareStoredGroupDeviceMessage'],
      repairRejectedDirectDeviceMessageInTurn: ((...args: any[]) => (self as any).repairRejectedDirectDeviceMessageInTurn(...args)) as ServiceCipherHost['repairRejectedDirectDeviceMessageInTurn'],
      encryptResend: ((...args: any[]) => (self as any).encryptResend(...args)) as ServiceCipherHost['encryptResend'],
      get contactProfileStateStore() { return self.contactProfileStateStore; },
      get contentAdapter() { return self.contentAdapter; },
      get deviceId() { return self.deviceId; },
      get endorsementManager() { return self.endorsementManager; },
      get endorsementManagerResolver() { return self.endorsementManagerResolver; },
      get endorsementRefresher() { return self.endorsementRefresher; },
      get fanOut() { return self.fanOut; },
      get groupContextProvider() { return self.groupContextProvider; },
      get groupSecretParamsProvider() { return self.groupSecretParamsProvider; },
      get groupSendBarrierChecker() { return self.groupSendBarrierChecker; },
      get groupSenderKeys() { return self.groupSenderKeys; },
      get lock() { return self.lock; },
      get logger() { return self.logger; },
      get ownDeviceListChanged() { return self.ownDeviceListChanged; },
      get ownDevicesFirstSeen() { return self.ownDevicesFirstSeen; },
      get recipientDeviceListCheckedAt() { return self.recipientDeviceListCheckedAt; },
      get remoteObjectStore() { return self.remoteObjectStore; },
      get sealedSenderDeliveryMode() { return self.sealedSenderDeliveryMode; },
      get sealedSenderIdentifiedFallback() { return self.sealedSenderIdentifiedFallback; },
      get sealedSenderProvider() { return self.sealedSenderProvider; },
      get senderKeyHandoffs() { return self.senderKeyHandoffs; },
      get senderKeyManager() { return self.senderKeyManager; },
      get sesameManager() { return self.sesameManager; },
      get sessionCallbacks() { return self.sessionCallbacks; },
      get signalProtocolRelay() { return self.signalProtocolRelay; },
      get signalRelayProtocolErrorReporter() { return self.signalRelayProtocolErrorReporter; },
      get storage() { return self.storage; },
      get userId() { return self.userId; },
      archiveDeviceSession: ((...args: any[]) => (SessionCoordinatorOps.archiveDeviceSession as any)(host, ...args)) as ServiceCipherHost['archiveDeviceSession'],
      buildSentSyncTranscript: ((...args: any[]) => (self as any).buildSentSyncTranscript(...args)) as ServiceCipherHost['buildSentSyncTranscript'],
      cipherReceiveHost: ((...args: any[]) => (self as any).cipherReceiveHost(...args)) as ServiceCipherHost['cipherReceiveHost'],
      contentWithGroupContext: ((...args: any[]) => (self as any).contentWithGroupContext(...args)) as ServiceCipherHost['contentWithGroupContext'],
      currentDistribution: ((...args: any[]) => (SenderKeyHandoffsOps.currentDistribution as any)(host, ...args)) as ServiceCipherHost['currentDistribution'],
      currentGroupDistribution: ((...args: any[]) => (SenderKeyHandoffsOps.currentGroupDistribution as any)(host, ...args)) as ServiceCipherHost['currentGroupDistribution'],
      declaresDeviceSets: ((...args: any[]) => (SessionCoordinatorOps.declaresDeviceSets as any)(host, ...args)) as ServiceCipherHost['declaresDeviceSets'],
      decryptPairwise: ((...args: any[]) => (SessionCoordinatorOps.decryptPairwise as any)(host, ...args)) as ServiceCipherHost['decryptPairwise'],
      encryptToGroup: ((...args: any[]) => (self as any).encryptToGroup(...args)) as ServiceCipherHost['encryptToGroup'],
      encryptToUser: ((...args: any[]) => (DirectOutboxOps.encryptToUser as any)(host, ...args)) as ServiceCipherHost['encryptToUser'],
      endOrRethrow: ((...args: any[]) => (DirectOutboxOps.endOrRethrow as any)(host, ...args)) as ServiceCipherHost['endOrRethrow'],
      endPastDeadlineIntent: ((...args: any[]) => (DirectOutboxOps.endPastDeadlineIntent as any)(host, ...args)) as ServiceCipherHost['endPastDeadlineIntent'],
      endPastDeadlineManualResend: ((...args: any[]) => (ManualResendOps.endPastDeadlineManualResend as any)(host, ...args)) as ServiceCipherHost['endPastDeadlineManualResend'],
      endRefusedReplay: ((...args: any[]) => (ManualResendOps.endRefusedReplay as any)(host, ...args)) as ServiceCipherHost['endRefusedReplay'],
      ensureSessionsForUser: ((...args: any[]) => (SessionCoordinatorOps.ensureSessionsForUser as any)(host, ...args)) as ServiceCipherHost['ensureSessionsForUser'],
      findSentGroupId: ((...args: any[]) => (SenderKeyHandoffsOps.findSentGroupId as any)(host, ...args)) as ServiceCipherHost['findSentGroupId'],
      finishDeclaredSync: ((...args: any[]) => (DeclaredDirectOps.finishDeclaredSync as any)(host, ...args)) as ServiceCipherHost['finishDeclaredSync'],
      getDirectConversationId: ((...args: any[]) => (self as any).getDirectConversationId(...args)) as ServiceCipherHost['getDirectConversationId'],
      getResolvedContentAdapter: ((...args: any[]) => (self as any).getResolvedContentAdapter(...args)) as ServiceCipherHost['getResolvedContentAdapter'],
      groupSendContext: ((...args: any[]) => (GroupSendAdapterOps.groupSendContext as any)(host, ...args)) as ServiceCipherHost['groupSendContext'],
      hasActiveSession: ((...args: any[]) => (SessionCoordinatorOps.hasActiveSession as any)(host, ...args)) as ServiceCipherHost['hasActiveSession'],
      inRepairTurn: ((...args: any[]) => (SessionCoordinatorOps.inRepairTurn as any)(host, ...args)) as ServiceCipherHost['inRepairTurn'],
      invalidateAccountSenderKeyHandoffs: ((...args: any[]) => (SenderKeyHandoffsOps.invalidateAccountSenderKeyHandoffs as any)(host, ...args)) as ServiceCipherHost['invalidateAccountSenderKeyHandoffs'],
      invalidateSenderKeyHandoff: ((...args: any[]) => (SenderKeyHandoffsOps.invalidateSenderKeyHandoff as any)(host, ...args)) as ServiceCipherHost['invalidateSenderKeyHandoff'],
      localOwnDevices: ((...args: any[]) => (SessionCoordinatorOps.localOwnDevices as any)(host, ...args)) as ServiceCipherHost['localOwnDevices'],
      markUncheckedDeclaredPosts: ((...args: any[]) => (DeclaredDirectOps.markUncheckedDeclaredPosts as any)(host, ...args)) as ServiceCipherHost['markUncheckedDeclaredPosts'],
      postDirectDeviceMessage: ((...args: any[]) => (SealedTransportOps.postDirectDeviceMessage as any)(host, ...args)) as ServiceCipherHost['postDirectDeviceMessage'],
      postGroupDestination: ((...args: any[]) => (SealedTransportOps.postGroupDestination as any)(host, ...args)) as ServiceCipherHost['postGroupDestination'],
      postGroupSignalProtocolRelay: ((...args: any[]) => (SealedTransportOps.postGroupSignalProtocolRelay as any)(host, ...args)) as ServiceCipherHost['postGroupSignalProtocolRelay'],
      postSyncCopy: ((...args: any[]) => (self as any).postSyncCopy(...args)) as ServiceCipherHost['postSyncCopy'],
      postSyncMessage: ((...args: any[]) => (self as any).postSyncMessage(...args)) as ServiceCipherHost['postSyncMessage'],
      postToSignalProtocolRelay: ((...args: any[]) => (SealedTransportOps.postToSignalProtocolRelay as any)(host, ...args)) as ServiceCipherHost['postToSignalProtocolRelay'],
      postingControl: ((...args: any[]) => (SealedTransportOps.postingControl as any)(host, ...args)) as ServiceCipherHost['postingControl'],
      prepareDirectSyncMessages: ((...args: any[]) => (self as any).prepareDirectSyncMessages(...args)) as ServiceCipherHost['prepareDirectSyncMessages'],
      prepareGroupSenderKeyPayload: ((...args: any[]) => (SenderKeyHandoffsOps.prepareGroupSenderKeyPayload as any)(host, ...args)) as ServiceCipherHost['prepareGroupSenderKeyPayload'],
      prepareIntentSenderKeyHandoffs: ((...args: any[]) => (SenderKeyHandoffsOps.prepareIntentSenderKeyHandoffs as any)(host, ...args)) as ServiceCipherHost['prepareIntentSenderKeyHandoffs'],
      prepareStoredDirectDeviceMessage: ((...args: any[]) => (DirectOutboxOps.prepareStoredDirectDeviceMessage as any)(host, ...args)) as ServiceCipherHost['prepareStoredDirectDeviceMessage'],
      prepareStoredSyncMessage: ((...args: any[]) => (self as any).prepareStoredSyncMessage(...args)) as ServiceCipherHost['prepareStoredSyncMessage'],
      readOwnDeviceList: ((...args: any[]) => (SessionCoordinatorOps.readOwnDeviceList as any)(host, ...args)) as ServiceCipherHost['readOwnDeviceList'],
      readRecipientDeviceList: ((...args: any[]) => (SessionCoordinatorOps.readRecipientDeviceList as any)(host, ...args)) as ServiceCipherHost['readRecipientDeviceList'],
      recipientRegistrationId: ((...args: any[]) => (SealedTransportOps.recipientRegistrationId as any)(host, ...args)) as ServiceCipherHost['recipientRegistrationId'],
      recordSenderKeyHandoff: ((...args: any[]) => (self as any).recordSenderKeyHandoff(...args)) as ServiceCipherHost['recordSenderKeyHandoff'],
      refreshOwnDeviceList: ((...args: any[]) => (self as any).refreshOwnDeviceList(...args)) as ServiceCipherHost['refreshOwnDeviceList'],
      refreshPreMessageEndorsements: ((...args: any[]) => (GroupSendAdapterOps.refreshPreMessageEndorsements as any)(host, ...args)) as ServiceCipherHost['refreshPreMessageEndorsements'],
      repairRefusedDevices: ((...args: any[]) => (DeclaredDirectOps.repairRefusedDevices as any)(host, ...args)) as ServiceCipherHost['repairRefusedDevices'],
      replaceExpiredSessions: ((...args: any[]) => (SessionCoordinatorOps.replaceExpiredSessions as any)(host, ...args)) as ServiceCipherHost['replaceExpiredSessions'],
      replayDeclaredDirectIntent: ((...args: any[]) => (DeclaredDirectOps.replayDeclaredDirectIntent as any)(host, ...args)) as ServiceCipherHost['replayDeclaredDirectIntent'],
      replayManualResend: ((...args: any[]) => (ManualResendOps.replayManualResend as any)(host, ...args)) as ServiceCipherHost['replayManualResend'],
      reportIdentifiedFallback: ((...args: any[]) => (SealedTransportOps.reportIdentifiedFallback as any)(host, ...args)) as ServiceCipherHost['reportIdentifiedFallback'],
      reportOwnDeviceListChange: ((...args: any[]) => (SessionCoordinatorOps.reportOwnDeviceListChange as any)(host, ...args)) as ServiceCipherHost['reportOwnDeviceListChange'],
      resealStoredGroupBody: ((...args: any[]) => (SealedTransportOps.resealStoredGroupBody as any)(host, ...args)) as ServiceCipherHost['resealStoredGroupBody'],
      resendOutgoingMessage: ((...args: any[]) => (ManualResendOps.resendOutgoingMessage as any)(host, ...args)) as ServiceCipherHost['resendOutgoingMessage'],
      resendToDevice: ((...args: any[]) => (ManualResendOps.resendToDevice as any)(host, ...args)) as ServiceCipherHost['resendToDevice'],
      resolveDistributionSealedSender: ((...args: any[]) => (GroupSendAdapterOps.resolveDistributionSealedSender as any)(host, ...args)) as ServiceCipherHost['resolveDistributionSealedSender'],
      resolveGroupMemberDevices: ((...args: any[]) => (SenderKeyHandoffsOps.resolveGroupMemberDevices as any)(host, ...args)) as ServiceCipherHost['resolveGroupMemberDevices'],
      resolveGroupSendAuthorization: ((...args: any[]) => (self as any).resolveGroupSendAuthorization(...args)) as ServiceCipherHost['resolveGroupSendAuthorization'],
      resolveSealedSenderContext: ((...args: any[]) => (SealedTransportOps.resolveSealedSenderContext as any)(host, ...args)) as ServiceCipherHost['resolveSealedSenderContext'],
      resolveStoredDirectSealedSender: ((...args: any[]) => (DirectOutboxOps.resolveStoredDirectSealedSender as any)(host, ...args)) as ServiceCipherHost['resolveStoredDirectSealedSender'],
      restrictUnidentifiedAccessMode: ((...args: any[]) => (SealedTransportOps.restrictUnidentifiedAccessMode as any)(host, ...args)) as ServiceCipherHost['restrictUnidentifiedAccessMode'],
      sealReceipt: ((...args: any[]) => (SealedTransportOps.sealReceipt as any)(host, ...args)) as ServiceCipherHost['sealReceipt'],
      sealRetryRequest: ((...args: any[]) => (SealedTransportOps.sealRetryRequest as any)(host, ...args)) as ServiceCipherHost['sealRetryRequest'],
      sealStoredDeviceMessage: ((...args: any[]) => (GroupSendAdapterOps.sealStoredDeviceMessage as any)(host, ...args)) as ServiceCipherHost['sealStoredDeviceMessage'],
      sendCallEvidence: ((...args: any[]) => (SealedTransportOps.sendCallEvidence as any)(host, ...args)) as ServiceCipherHost['sendCallEvidence'],
      sendDeclaredDirectIntent: ((...args: any[]) => (DeclaredDirectOps.sendDeclaredDirectIntent as any)(host, ...args)) as ServiceCipherHost['sendDeclaredDirectIntent'],
      sendPhase: ((...args: any[]) => (SealedTransportOps.sendPhase as any)(host, ...args)) as ServiceCipherHost['sendPhase'],
      sendStoredDirectDeviceMessage: ((...args: any[]) => (DirectOutboxOps.sendStoredDirectDeviceMessage as any)(host, ...args)) as ServiceCipherHost['sendStoredDirectDeviceMessage'],
      sendToDevice: ((...args: any[]) => (SealedTransportOps.sendToDevice as any)(host, ...args)) as ServiceCipherHost['sendToDevice'],
      serializeDirectSealedSenderMessage: ((...args: any[]) => (SealedTransportOps.serializeDirectSealedSenderMessage as any)(host, ...args)) as ServiceCipherHost['serializeDirectSealedSenderMessage'],
      sweepSenderKeyHandoffs: ((...args: any[]) => (SenderKeyHandoffsOps.sweepSenderKeyHandoffs as any)(host, ...args)) as ServiceCipherHost['sweepSenderKeyHandoffs'],
      unresolvedRecipientEnd: ((...args: any[]) => (ManualResendOps.unresolvedRecipientEnd as any)(host, ...args)) as ServiceCipherHost['unresolvedRecipientEnd'],
      useIdentifiedDeliveryOrThrow: ((...args: any[]) => (SealedTransportOps.useIdentifiedDeliveryOrThrow as any)(host, ...args)) as ServiceCipherHost['useIdentifiedDeliveryOrThrow'],
      warnReleaseFailure: ((...args: any[]) => (SealedTransportOps.warnReleaseFailure as any)(host, ...args)) as ServiceCipherHost['warnReleaseFailure'],
      withoutGroupContext: ((...args: any[]) => (self as any).withoutGroupContext(...args)) as ServiceCipherHost['withoutGroupContext'],
    };
    return host;
  }
}
