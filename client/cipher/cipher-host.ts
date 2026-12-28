/**
 * Shared internal host contract for SignalProtocolServiceCipher collaborators.
 */

import * as CipherReceiveOps from './cipher-receive';
import {
  KeyedLock,
} from '../../internal/concurrency/keyed-lock';
import type {
  SignalProtocolRelayServer,
  SealedSenderAuth,
  GroupMemberDevice,
} from '../../remote/signal-relay/types';
import type {
  SignalProtocolRemoteObjectStore,
} from '../../remote/object-store';
import type {
  SignalProtocolLocalStore,
  ReceiveWorkSeed,
} from '../../types';
import type {
  SenderKeyHandoffDevice,
} from '../../types/api';
import {
  type SesameManager,
  type SesameMessage,
} from '../../internal/sesame/types';
import {
  type Logger,
} from '../../logger';
import {
  SenderKeyManager,
  type SenderKeyDistributionMessage,
} from '../../internal/protocol/sender-keys';
import {
  SenderKeyHandoffLedger,
} from '../../internal/protocol/sender-keys/handoff-ledger';
import type {
  EndorsementManager,
} from '../groups/endorsement-manager';
import {
  GroupSenderKeyOperations,
} from '../groups/group-sender-key-operations';
import type {
  SealedReceipt,
  SendOptions,
  SendResult,
} from '../contracts/types';
import {
  type ReservedSendTimestamp,
  type SendTimestampOrigin,
} from '../send/send-timestamp';
import {
  ContentHint,
} from '../../types/messages';
import {
  type GroupContentContext,
  type SignalProtocolContentAdapter,
} from '../contracts/content-adapter';
import {
  type OutgoingIntentEndReport,
  type RetryResendTarget,
  type StoredDestinationProgress,
  type StoredGroupSharedMessage,
  type StoredManualResend,
  type StoredOutgoingDeviceMessage,
  type StoredOutgoingMessageIntent,
} from '../../local/store/reliability';
import {
  type BoundedFanOut,
} from '../../internal/concurrency/bounded-fan-out';
import {
  type SignalProtocolRelayPostAcceptance,
} from '../signal-relay-wire/signal-relay-acceptance';
import {
  SendCallEvidence,
  type ManualResendEndReport,
  type SendDestination,
} from '../send/send-deadline';
import {
  type IntentContent,
} from '../send/send-intent-driver';
import {
  SignalProtocolRelayProtocolError,
  type DeviceSetAccountRepair,
  type DeviceSetDevice,
  type DeviceSetPhase,
  type DeviceSetUnresolved,
  type DeclaredPostReceipt,
  type DeclaredSyncOutcome,
} from '../send/device-set-reconciliation';
import {
  type SyncCopyRebuild,
} from '../groups/outbox';
import {
  type ResolvedSealedSenderContext,
} from './sealed-sender';
import {
  type ContactProfileStateStore,
} from '../../profile/contact-state';
import {
  type EncryptedResend,
  type ResendOptions,
  type OwnDeviceListChange,
  type DevicePostControl,
  type PreparedSealedBody,
  type SenderKeyHandoffDistribution,
  type PreMessageRepair,
  type SyncCopyRepair,
  type RecipientDeviceList,
  type SealedSenderProvider,
  type SendSessionCallbacks,
  type EndorsementRefresher,
  type GroupSendBarrierChecker,
} from './cipher-contracts';

export interface ServiceCipherHost {
  readonly userId: string;
  readonly deviceId: number;
  readonly sesameManager: SesameManager;
  readonly senderKeyManager: SenderKeyManager;
  readonly storage: SignalProtocolLocalStore;
  readonly signalProtocolRelay?: SignalProtocolRelayServer;
  readonly remoteObjectStore?: SignalProtocolRemoteObjectStore;
  readonly contentAdapter?: SignalProtocolContentAdapter;
  readonly logger: Required<Logger>;
  readonly fanOut: BoundedFanOut;
  readonly lock: KeyedLock;
  readonly groupSenderKeys: GroupSenderKeyOperations;
  readonly senderKeyHandoffs: SenderKeyHandoffLedger;
  readonly sessionCallbacks?: SendSessionCallbacks;
  readonly recipientDeviceListCheckedAt: Map<string, number>;
  readonly sealedSenderProvider?: SealedSenderProvider;
  readonly sealedSenderDeliveryMode: import('../config').SealedSenderDeliveryMode;
  readonly sealedSenderIdentifiedFallback?: import('../config').SealedSenderConfig['onIdentifiedFallback'];
  readonly signalRelayProtocolErrorReporter?: (error: SignalProtocolRelayProtocolError) => Promise<void>;
  readonly ownDevicesFirstSeen?: (deviceIds: readonly number[]) => void;
  readonly ownDeviceListChanged?: (change: OwnDeviceListChange) => void;
  readonly contactProfileStateStore?: ContactProfileStateStore;
  readonly endorsementManager?: EndorsementManager;
  readonly endorsementManagerResolver?: () => Promise<EndorsementManager | undefined>;
  readonly endorsementRefresher?: EndorsementRefresher;
  readonly groupSendBarrierChecker?: GroupSendBarrierChecker;
  readonly groupSecretParamsProvider?: (
    groupId: string
  ) => Promise<import('../../internal/protocol/zk/groups/group-params').GroupSecretParams | null>;
  readonly groupContextProvider?: (groupId: string) => Promise<GroupContentContext | null>;

  archiveDeviceSession(userId: string,
    deviceId: number,
    stopSignal?: AbortSignal): Promise<void>;
  buildSentSyncTranscript(conversationId: string,
    plaintextBytes: Uint8Array,
    timestamp: number,
    recipientUserId?: string): Uint8Array;
  cipherReceiveHost(): CipherReceiveOps.CipherReceiveHost;
  contentWithGroupContext(groupId: string,
    plaintextBytes: Uint8Array): Promise<Uint8Array>;
  currentDistribution(intent: StoredOutgoingMessageIntent): Promise<SenderKeyHandoffDistribution | undefined>;
  currentGroupDistribution(groupId: string,
    stopSignal?: AbortSignal): Promise<{ groupId: string; distribution: SenderKeyDistributionMessage } | null>;
  declaresDeviceSets(): boolean;
  decryptPairwise(sesameMessage: SesameMessage, seed?: ReceiveWorkSeed): Promise<string>;
  encryptToGroup(groupId: string,
    plaintextBytes: Uint8Array,
    options: SendOptions & SendTimestampOrigin & { clientMessageId: string },
    sessions: SendSessionCallbacks | undefined,
    stopSignal?: AbortSignal): Promise<SendResult>;
  encryptToUser(recipientUserId: string,
    plaintextBytes: Uint8Array,
    options: SendOptions & SendTimestampOrigin & { clientMessageId: string },
    sessions: SendSessionCallbacks | undefined,
    stopSignal?: AbortSignal): Promise<SendResult>;
  endOrRethrow(intent: StoredOutgoingMessageIntent,
    evidence: SendCallEvidence,
    error: unknown): Promise<never>;
  endPastDeadlineIntent(clientMessageId: string,
    report?: OutgoingIntentEndReport): Promise<void>;
  endPastDeadlineManualResend(clientMessageId: string,
    manualMessageId: string): Promise<{ intent: StoredOutgoingMessageIntent; resend: StoredManualResend } | undefined>;
  endRefusedReplay(intent: StoredOutgoingMessageIntent,
    evidence: SendCallEvidence): Promise<void>;
  ensureSessionsForUser(recipientUserId: string,
    sessions: SendSessionCallbacks | undefined,
    sendFirst?: boolean,
    readDevices?: readonly GroupMemberDevice[]): Promise<boolean>;
  findSentGroupId(recipientUserId: string,
    clientTimestamp: number): Promise<string | undefined>;
  finishDeclaredSync(intent: StoredOutgoingMessageIntent,
    encrypt: (device: DeviceSetDevice) => Promise<SyncCopyRebuild>,
    sessions: SendSessionCallbacks | undefined,
    stopSignal: AbortSignal | undefined,
    beforeRequest?: () => Promise<void>,
    evidence?: SendCallEvidence): Promise<DeclaredSyncOutcome>;
  getDirectConversationId(recipientUserId: string): string;
  getResolvedContentAdapter(): SignalProtocolContentAdapter;
  groupSendContext(groupId: string): Promise<GroupContentContext | undefined>;
  hasActiveSession(recipientUserId: string): Promise<boolean>;
  inRepairTurn<T>(recipientUserId: string, repair: () => Promise<T>): Promise<T>;
  invalidateAccountSenderKeyHandoffs(userId: string): Promise<boolean>;
  invalidateSenderKeyHandoff(groupId: string, device: SenderKeyHandoffDevice): Promise<boolean>;
  localOwnDevices(): Promise<GroupMemberDevice[]>;
  markUncheckedDeclaredPosts<T extends object>(result: T,
    receipts: readonly DeclaredPostReceipt[],
    clientMessageId: string): T;
  postDirectDeviceMessage(intent: StoredOutgoingMessageIntent,
    message: StoredOutgoingDeviceMessage,
    control: DevicePostControl,
    evidence: SendCallEvidence): Promise<SignalProtocolRelayPostAcceptance>;
  postGroupDestination(clientMessageId: string,
    destination: SendDestination,
    evidence: SendCallEvidence,
    control: DevicePostControl,
    post: (control: DevicePostControl) => Promise<SignalProtocolRelayPostAcceptance>): Promise<SignalProtocolRelayPostAcceptance>;
  postGroupSignalProtocolRelay<T>(send: () => Promise<T>,
    sealed: boolean,
    control: DevicePostControl,
    evidence: SendCallEvidence,
    clientMessageId: string,
    destination: SendDestination | readonly SendDestination[]): Promise<T>;
  postSyncCopy(signalProtocolRelay: SignalProtocolRelayServer,
    message: StoredOutgoingDeviceMessage,
    control: DevicePostControl): Promise<SignalProtocolRelayPostAcceptance>;
  postSyncMessage(signalProtocolRelay: SignalProtocolRelayServer,
    message: StoredOutgoingDeviceMessage,
    control: DevicePostControl,
    repair: SyncCopyRepair,
    gate?: (postMessageId: string | undefined) => () => Promise<void>): Promise<SignalProtocolRelayPostAcceptance | undefined>;
  postToSignalProtocolRelay<T>(send: () => Promise<T>,
    sealed: boolean,
    control: DevicePostControl): Promise<T>;
  postingControl(evidence: SendCallEvidence,
    base: DevicePostControl): DevicePostControl;
  prepareDirectSyncMessages(intent: StoredOutgoingMessageIntent,
    plaintextBytes: Uint8Array,
    deviceIds: readonly number[]): Promise<StoredOutgoingDeviceMessage[]>;
  prepareGroupSenderKeyPayload(actualGroupId: string,
    plaintextBytes: Uint8Array,
    options: SendOptions & { clientMessageId: string; timestamp: number },
    sessions: SendSessionCallbacks | undefined,
    readMembers: () => Promise<GroupMemberDevice[]>,
    stopSignal: AbortSignal | undefined): Promise<{
    ciphertext: Uint8Array;
    preMessages: StoredOutgoingDeviceMessage[];
    senderKeyDistributionId?: string;
    /** The distribution, for a repair in this attempt only. */
    distribution?: SenderKeyHandoffDistribution;
  }>;
  prepareIntentSenderKeyHandoffs(intent: StoredOutgoingMessageIntent,
    listed: readonly GroupMemberDevice[],
    repair: PreMessageRepair,
    sessions: SendSessionCallbacks | undefined,
    stopSignal: AbortSignal | undefined): Promise<StoredOutgoingDeviceMessage[]>;
  prepareStoredDirectDeviceMessage(message: import('../../internal/sesame/types').SesameMessage,
    sealedSender: ResolvedSealedSenderContext | null,
    contentHint: ContentHint | undefined): Promise<StoredOutgoingDeviceMessage>;
  prepareStoredSyncMessage(message: SesameMessage,
    clientMessageId?: string): Promise<StoredOutgoingDeviceMessage>;
  readOwnDeviceList(sessions: SendSessionCallbacks | undefined,
    stopSignal: AbortSignal | undefined): Promise<GroupMemberDevice[]>;
  readRecipientDeviceList(recipientUserId: string,
    sessions: SendSessionCallbacks,
    hasActiveSession: boolean,
    onList?: (listed: ReadonlySet<number>) => void,
    readDevices?: readonly GroupMemberDevice[]): Promise<RecipientDeviceList | undefined>;
  recipientRegistrationId(userId: string, deviceId: number): Promise<number | undefined>;
  recordSenderKeyHandoff(groupId: string,
    message: StoredOutgoingDeviceMessage): Promise<void>;
  refreshOwnDeviceList(stopSignal: AbortSignal | undefined): Promise<void>;
  refreshPreMessageEndorsements(groupId: string,
    recipientUserIds: string[]): Promise<void>;
  repairRefusedDevices(sessions: SendSessionCallbacks,
    repair: DeviceSetAccountRepair,
    options: {
      phase: DeviceSetPhase;
      stopSignal: AbortSignal | undefined;
      /** The registration that the refused post named for a device. */
      postedRegistration(device: DeviceSetDevice): number | undefined;
      /** True when the pass refused the account here, because it had no post. */
      unposted: boolean;
      forget?(device: DeviceSetDevice): Promise<void>;
    }): Promise<{
    removed: DeviceSetDevice[];
    ready: DeviceSetDevice[];
    bundleMissing: DeviceSetDevice[];
  }>;
  replaceExpiredSessions(recipientUserId: string,
    sessions: SendSessionCallbacks | undefined): Promise<void>;
  replayDeclaredDirectIntent(existing: StoredOutgoingMessageIntent,
    plaintextBytes: Uint8Array,
    sessions: SendSessionCallbacks | undefined,
    stopSignal: AbortSignal | undefined,
    evidence: SendCallEvidence): Promise<SendResult>;
  replayManualResend(clientMessageId: string,
    options: { stopSignal?: AbortSignal; report: ManualResendEndReport }): Promise<void>;
  reportIdentifiedFallback(recipientUserId: string): Promise<void>;
  reportOwnDeviceListChange(added: readonly number[], removed: readonly number[]): void;
  resealStoredGroupBody(intent: StoredOutgoingMessageIntent,
    body: StoredGroupSharedMessage): Promise<string | undefined>;
  resendOutgoingMessage(clientMessageId: string,
    content: IntentContent | undefined,
    options?: { stopSignal?: AbortSignal; report?: ManualResendEndReport }): Promise<SendResult>;
  resendToDevice(recipientUserId: string,
    recipientDeviceId: number,
    content: string | null,
    options: {
      timestamp: number;
      contentHint?: ContentHint;
      retry?: RetryResendTarget;
      senderKeyHandoff?: { groupId: string; senderKeyId: string; generation: number };
    },
    stopSignal?: AbortSignal): Promise<boolean>;
  resolveDistributionSealedSender(recipientUserId: string,
    groupId: string): Promise<ResolvedSealedSenderContext | null>;
  resolveGroupMemberDevices(groupId: string,
    options: SendOptions | undefined,
    stopSignal: AbortSignal | undefined): Promise<GroupMemberDevice[]>;
  resolveGroupSendAuthorization(groupId: string,
    recipientUserIds: string[],
    renew?: boolean): Promise<Extract<SealedSenderAuth, { type: 'groupSendToken' }> | null>;
  resolveSealedSenderContext(recipientUserId: string,
    groupId?: string): Promise<ResolvedSealedSenderContext | null>;
  resolveStoredDirectSealedSender(intent: StoredOutgoingMessageIntent): Promise<ResolvedSealedSenderContext | null>;
  restrictUnidentifiedAccessMode(recipientUserId: string): Promise<void>;
  sealReceipt(recipientUserId: string,
    recipientDeviceId: number,
    ciphertextBase64: string): Promise<SealedReceipt | undefined>;
  sealRetryRequest(recipientUserId: string,
    recipientDeviceId: number,
    payloadBase64: string): Promise<SealedReceipt | undefined>;
  sealStoredDeviceMessage(message: StoredOutgoingDeviceMessage,
    sealedSender: ResolvedSealedSenderContext,
    deliveryMode: 'preferred' | 'required',
    contentHint?: ContentHint): Promise<StoredOutgoingDeviceMessage>;
  sendCallEvidence(intent: StoredOutgoingMessageIntent): SendCallEvidence;
  sendDeclaredDirectIntent(intent: StoredOutgoingMessageIntent,
    plaintextBytes: Uint8Array,
    sessions: SendSessionCallbacks | undefined,
    stopSignal: AbortSignal | undefined,
    evidence: SendCallEvidence): Promise<SendResult>;
  sendPhase<T extends { recipientUserId: string; recipientDeviceId: number }, R>(messages: readonly T[],
    task: (message: T) => Promise<R>,
    phase: 'pre-message' | 'device' | 'sync',
    stopSignal?: AbortSignal): Promise<R[]>;
  sendStoredDirectDeviceMessage(intent: StoredOutgoingMessageIntent,
    message: StoredOutgoingDeviceMessage,
    control: DevicePostControl): Promise<SignalProtocolRelayPostAcceptance>;
  sendToDevice(msg: {
      recipientUserId: string;
      recipientDeviceId: number;
      timestamp: number;
      clientMessageId?: string;
    },
    ciphertextBase64: string,
    messageType: 'prekey_bundle' | 'ciphertext' | 'sender_key',
    recipientRegistrationId: number | undefined,
    sealedSender: ResolvedSealedSenderContext | null,
    contentHint?: ContentHint,
    clientMessageId?: string,
    preparedSealedSender?: PreparedSealedBody,
    control?: DevicePostControl): Promise<SignalProtocolRelayPostAcceptance>;
  serializeDirectSealedSenderMessage(msg: {
      recipientUserId: string;
      recipientDeviceId: number;
    },
    ciphertextBase64: string,
    messageType: 'prekey_bundle' | 'ciphertext' | 'sender_key' | 'retry_request',
    recipientRegistrationId: number | undefined,
    sealedSender: ResolvedSealedSenderContext,
    contentHint: ContentHint | undefined): Promise<string>;
  sweepSenderKeyHandoffs(): Promise<number>;
  unresolvedRecipientEnd(clientMessageId: string,
    evidence: SendCallEvidence,
    unresolved: DeviceSetUnresolved): Promise<
    { outcome: NonNullable<StoredOutgoingMessageIntent['outcome']>; destinationProgress: Record<string, StoredDestinationProgress> } | undefined
  >;
  useIdentifiedDeliveryOrThrow(recipientUserId: string, reason: string): null;
  warnReleaseFailure(reservation: ReservedSendTimestamp, error: unknown): void;
  withoutGroupContext(plaintext: string): string;
  encryptResend(recipientUserId: string, recipientDeviceId: number, content: string | Uint8Array, options: ResendOptions): Promise<EncryptedResend>;
  repairRejectedDirectDeviceMessageInTurn(intent: StoredOutgoingMessageIntent, rejected: StoredOutgoingDeviceMessage, plaintextBytes: Uint8Array, sessions: SendSessionCallbacks): Promise<{ replacement: StoredOutgoingDeviceMessage; entry: StoredDestinationProgress }>;
  prepareStoredGroupDeviceMessage(member: GroupMemberDevice, groupId: string, ciphertext: string, timestamp: number, contentHint: ContentHint | undefined): Promise<StoredOutgoingDeviceMessage>;
  refreshGroupSendEndorsements(groupId: string, recipientUserIds: string[], renew?: boolean): Promise<EndorsementManager | null>;
}
