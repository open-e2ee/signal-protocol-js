/**
 * Shared internal host contract for DefaultSignalProtocolClient collaborators.
 */

import type {
  GroupAuthority,
} from '../groups/group-authority';
import type {
  Envelope,
  SignalProtocolRelayServer,
  Unsubscribe,
} from '../../remote/signal-relay/types';
import type { SignalProtocolRelayDeliveryReceipt } from '../signal-relay-wire/signal-relay-receipt-intake';
import type { RetainedIdentities } from '../../internal/manager/retained-identity';
import type {
  SignalProtocolRemoteObjectStore,
} from '../../remote/object-store';
import type {
  IdentityType,
} from '../../keys';
import type {
  SendLogDevice,
  SignalProtocolClient,
  SignalProtocolLocalStore,
  SignalProtocolManager,
} from '../../types';
import {
  ContentHint,
} from '../../types/messages';
import {
  type SignalProtocolClientHooks,
} from '../contracts/event-hooks';
import type {
  KeyTransparencyRuntime,
} from '../key-transparency/runtime';
import {
  DeliveryStatusTracker,
} from '../send/delivery-status';
import {
  type ProgressCallback,
  type SignalProtocolClientConfig,
} from '../config';
import type {
  SesameManager,
} from '../../internal/sesame/types';
import {
  type Logger,
} from '../../logger';
import {
  SenderKeyManager,
  type SenderKeyDistributionMessage,
} from '../../internal/protocol/sender-keys';
import {
  type ParsedReceiptContent,
  type ParsedTypingContent,
  type BlockedRecipientsSyncInput,
  type MediaAttachmentDeleteSyncInput,
  type GroupContentContext,
  type ReadSyncEntryInput,
  type RecipientUsernameSyncInput,
  type SignalProtocolContentAdapter,
  type ViewOnceOpenSyncInput,
} from '../contracts/content-adapter';
import {
  type GroupInitStatus,
} from '../groups/group-init-status';
import {
  GroupSenderKeyOperations,
} from '../groups/group-sender-key-operations';
import {
  type GroupMembershipChecker,
} from '../groups/group-receive-authorization';
import {
  GroupFetcher,
} from '../groups/group-fetcher';
import {
  GroupKeySync,
} from '../groups/group-key-sync';
import {
  SignalProtocolServiceCipher,
  type SendSessionCallbacks,
} from '../cipher/service-cipher';
import {
  ResendableContent,
} from '../send/resendable-content';
import type {
  ContentRecoveryStatus,
} from '../../types/protocol-config';
import type {
  DataMessageInput,
} from '../contracts/types';
import type {
  AttachmentTransferOptions,
  SignalProtocolClientContext,
  SendOptions,
  SendResult,
  IncomingEnvelope,
  PendingReceive,
  ProcessEnvelopeOptions,
  ReceiveOutcome,
} from '../contracts/types';
import {
  TypingAction,
} from '../contracts/types';
import * as PreKeyOps from '../prekeys/prekeys';
import * as RetryOps from '../retry';
import {
  type RetryFamilyReceive,
} from '../retry/retry-family';
import {
  type OutgoingIntentEndReport,
  type StoredOutgoingDeviceMessage,
} from '../../local/store/reliability';
import {
  SendIntentDriver,
} from '../send/send-intent-driver';
import {
  ReceiveQueue,
} from '../receive/receive-queue';
import * as SignalProtocolRelaySubscriptionOps from '../receive/signal-relay-subscription';
import {
  SignalProtocolClientState,
} from './state';
import type {
  FirstSyncInput,
} from './first-sync-bundle';
import type {
  BoundedFanOut,
} from '../../internal/concurrency/bounded-fan-out';
import { type MediaAttachmentPointer } from '../../attachments/types';
import {
  GroupManager,
} from '../../internal/groups';
import type {
  DecryptedGroup,
  AccessControl,
  GroupMemberInput,
  GroupStateStore,
} from '../../internal/groups';
import type {
  GroupId,
} from '../../internal/groups/group-id';
import type { ResendJobDriver } from '../retry/recovery-driver';
import type { RetryRequestScheduler } from '../retry/retry-request-lifecycle';
import type { SignalProtocolRelayWork } from '../signal-relay-wire/signal-relay-work';
import type { ResolvedContentRecoveryPolicy } from '../contracts/storage-protection';
import type {
  DeviceSessionEstablishment,
  MultiDeviceSessionResult,
} from '../../internal/sesame/device-registry';

export interface ClientCoreHost {
  readonly client: SignalProtocolClient;
  readonly _contentRecoveryStatus: ContentRecoveryStatus;
  readonly _storage: SignalProtocolLocalStore;
  _syncStatus: 'synced' | 'failed' | 'none';
  readonly _userId: string;
  readonly cipher: SignalProtocolServiceCipher;
  readonly config: SignalProtocolClientConfig;
  readonly contentAdapter: SignalProtocolContentAdapter;
  readonly contentRecoveryPolicy: ResolvedContentRecoveryPolicy;
  readonly ctx: SignalProtocolClientContext;
  readonly deliveries: DeliveryStatusTracker;
  readonly deliveryReceiptSends: Map<SignalProtocolRelayWork, Promise<void>>;
  readonly deviceId: number;
  readonly fanOut: BoundedFanOut;
  readonly groupFetcher?: GroupFetcher;
  readonly groupKeySync?: GroupKeySync;
  readonly groupManager?: GroupManager;
  readonly groupMembership: GroupMembershipChecker;
  readonly groupSenderKeys: GroupSenderKeyOperations;
  readonly groupSessionFor?: (authority: GroupAuthority) => {
    manager: GroupManager;
    endorsementManager?: GroupAuthority['endorsementManager'];
  };
  readonly groupStore?: GroupStateStore;
  readonly groups: Promise<GroupManager>;
  readonly hooks: SignalProtocolClientHooks;
  readonly isSealedSenderEnabled: boolean;
  readonly keyTransparency: KeyTransparencyRuntime | undefined;
  readonly logger: Required<Logger>;
  readonly manager: SignalProtocolManager;
  readonly rateLimitState: RetryOps.RetryRateLimitState;
  receiptIntakeUnsubscribe: Unsubscribe | undefined;
  readonly receiveQueue: ReceiveQueue;
  readonly remoteObjectStore?: SignalProtocolRemoteObjectStore;
  readonly resendJobs: ResendJobDriver;
  resendJobsOnConnect: (() => void) | undefined;
  readonly resendableContent: ResendableContent;
  resendableDowngradeLogged: boolean;
  readonly retryConfig: RetryOps.RetryConfig;
  retryLifecycleStarted: boolean;
  readonly retryRequests: RetryRequestScheduler;
  readonly retryResponseState: RetryOps.RetryResponseState;
  sendDriverOnConnect: (() => void) | undefined;
  readonly sendIntents: SendIntentDriver;
  readonly senderKeyManager: SenderKeyManager;
  readonly sesameManager: SesameManager;
  readonly signalProtocolRelay?: SignalProtocolRelayServer;
  signalProtocolRelayUnsubscribe?: Unsubscribe;
  readonly signalRelaySubscriptionConfig: SignalProtocolRelaySubscriptionOps.SignalProtocolRelaySubscriptionConfig;
  readonly signalRelaySubscriptionState: SignalProtocolRelaySubscriptionOps.SignalProtocolRelaySubscriptionState;
  readonly state: SignalProtocolClientState;
  stopping?: Promise<void>;
  readonly userId: string;

  fetchSenderCertificate(): Promise<string>;
  startRetryRequests(): void;
  establishMultiDeviceSessionsFor(
    signalProtocolRelay: SignalProtocolRelayServer,
    userId: string,
    establishment: DeviceSessionEstablishment
  ): Promise<MultiDeviceSessionResult>;

  acceptGroupMemberInvitation(groupId: GroupId): Promise<void>;
  addGroupMember(groupId: GroupId,
    editorAci: Uint8Array,
    member: GroupMemberInput): Promise<void>;
  clearAllData(): Promise<void>;
  commitIncomingEnvelopes(envelopes: IncomingEnvelope[]): Promise<{
    processedMessageIds: string[];
    failedMessageIds: string[];
    release: () => void;
  }>;
  completeReceive(messageId: string): Promise<void>;
  createGroup(creatorAci: Uint8Array,
    creatorProfileKey: Uint8Array,
    members: GroupMemberInput[],
    title: string,
    options?: {
      description?: string;
      accessControl?: Partial<AccessControl>;
      avatarUrl?: string;
      disappearingMessagesDuration?: number;
    }): Promise<{ groupId: GroupId; masterKey: Uint8Array }>;
  createGroupInviteLink(groupId: GroupId, editorAci: Uint8Array): Promise<string>;
  createGroupSenderKey(groupId: string): Promise<{
    senderKeyId: string;
    distributionMessage: SenderKeyDistributionMessage;
  }>;
  declineGroupMemberInvitation(groupId: GroupId,
    identity?: 'aci' | 'pni'): Promise<void>;
  decryptEnvelope(envelope: IncomingEnvelope): Promise<{ plaintext: string; groupContext?: GroupContentContext }>;
  deleteGroupSenderKey(groupId: string): Promise<void>;
  deleteRemoteAttachment(attachment: MediaAttachmentPointer,
    options?: Pick<AttachmentTransferOptions, 'signal' | 'onProgress'>): Promise<void>;
  discardPendingReceive(messageId: string): Promise<PendingReceive | null>;
  distributeGroupSenderKey(groupId: string, memberUserIds: string[]): Promise<void>;
  distributeSenderKeyToUser(groupId: string, recipientUserId: string): Promise<void>;
  downloadAttachment(attachment: MediaAttachmentPointer,
    options?: AttachmentTransferOptions): Promise<import('../contracts/types').DownloadedAttachment>;
  encryptGroupMessage(groupId: string, plaintext: string): Promise<Uint8Array>;
  firstSyncSerializer(): ((input: FirstSyncInput) => Uint8Array) | undefined;
  flushPendingDeliveryReceipts(): Promise<void>[];
  forceCompleteKeyReset(): Promise<PreKeyOps.ForceKeyResetResult>;
  forgetSentContent(clientMessageId: string): Promise<boolean>;
  getGroupInitStatus(groupId: GroupId): Promise<GroupInitStatus | null>;
  getGroupSenderKeyDistribution(groupId: string): Promise<SenderKeyDistributionMessage | null>;
  getGroupSenderKeyStats(groupId: string,
    senderId: string,
    senderDeviceId: number): Promise<{
    chainIndex: number;
    generation: number;
    skippedKeysCount: number;
  }>;
  getGroupState(groupId: GroupId): Promise<DecryptedGroup>;
  getPendingRecipients(clientMessageId: string): Promise<SendLogDevice[]>;
  groupContentHint(requested: ContentHint | undefined,
    dataMessage: boolean): ContentHint | undefined;
  handleGroupMembershipChange(groupId: string,
    change: 'member_added' | 'member_removed' | 'metadata_changed'): Promise<{
    rotated: boolean;
    distributionMessage?: SenderKeyDistributionMessage;
  }>;
  hasGroupSenderKey(groupId: string): Promise<boolean>;
  joinGroupViaInviteLink(url: string,
    userAci: Uint8Array,
    userProfileKey: Uint8Array): Promise<{ groupId: GroupId; status: 'joined' | 'pending_approval' }>;
  leaveGroup(groupId: GroupId, userAci: Uint8Array): Promise<void>;
  listPendingReceives(query?: { ready?: boolean; after?: string; limit?: number }): Promise<{ items: PendingReceive[]; next?: string }>;
  markAsRead(messageId: string): Promise<void>;
  markMessageDeliveredSilently(envelopeId: string | undefined,
    options?: { markDelivered?: (id: string) => Promise<void> }): Promise<void>;
  processGroupSenderKeyDistribution(groupId: string,
    senderId: string,
    senderDeviceId: number,
    message: SenderKeyDistributionMessage): Promise<void>;
  processIncomingEnvelope(envelope: IncomingEnvelope,
    options?: ProcessEnvelopeOptions): Promise<ReceiveOutcome>;
  processIncomingEnvelopes(envelopes: IncomingEnvelope[],
    options?: ProcessEnvelopeOptions): Promise<
    Array<
      | { envelope: IncomingEnvelope; outcome: ReceiveOutcome }
      | { envelope: IncomingEnvelope; error: Error }
    >
  >;
  processPendingReceives(options?: { deadlineMs?: number }): Promise<{ processed: number; remaining: number }>;
  receiveIncomingEnvelopes(envelopes: IncomingEnvelope[]): Promise<{
    processedMessageIds: string[];
    failedMessageIds: string[];
  }>;
  regeneratePreKeysWithFreshIds(): Promise<void>;
  registerHook<K extends keyof import('../contracts/event-hooks').SignalProtocolClientHooks>(name: K,
    callback: NonNullable<import('../contracts/event-hooks').SignalProtocolClientHooks[K]>): void;
  releaseDeliveries(clientMessageId: string): void;
  removeGroupMember(groupId: GroupId,
    editorAci: Uint8Array,
    targetAci: Uint8Array): Promise<void>;
  resendMessage(clientMessageId: string): Promise<SendResult>;
  rotateAccountIdentity(expectedCurrentCommitment: Uint8Array,
    identityType?: IdentityType): Promise<void>;
  rotateGroupSenderKey(groupId: string): Promise<{
    senderKeyId: string;
    distributionMessage: SenderKeyDistributionMessage;
  }>;
  send(recipientId: string,
    content: DataMessageInput | string | Uint8Array,
    options?: SendOptions): Promise<SendResult>;
  sendFirstSyncToOwnDevice(payload: Uint8Array,
    deviceId: number,
    timestamp: number,
    options?: {
      readonly signal?: AbortSignal;
      readonly checkCopy?: (copy: StoredOutgoingDeviceMessage) => void;
    }): Promise<'accepted' | 'unlisted' | 'not-accepted'>;
  sendReadReceipt(recipientUserId: string, timestamps: number[]): Promise<void>;
  sendRetryRequestInternal(envelope: IncomingEnvelope,
    error: Error,
    family: RetryFamilyReceive,
    fingerprint: string | undefined,
    options?: ProcessEnvelopeOptions): Promise<void>;
  sendSessionCallbacks(context: () => SignalProtocolClientContext,
    stopSignal?: AbortSignal): SendSessionCallbacks | undefined;
  sendTypingIndicator(recipientUserId: string,
    recipientDeviceId: number,
    conversationId: string,
    action: TypingAction,
    groupId?: string): Promise<void>;
  sendViewedReceipt(recipientUserId: string, timestamps: number[]): Promise<void>;
  sendWithContext(recipientId: string,
    content: DataMessageInput | string | Uint8Array,
    options: SendOptions | undefined,
    context: SignalProtocolClientContext,
    stopSignal: AbortSignal | undefined,
    report?: OutgoingIntentEndReport): Promise<SendResult>;
  signalRelaySubscriptionCallbacks(ctx: SignalProtocolClientContext,
    stopSignal?: AbortSignal): SignalProtocolRelaySubscriptionOps.SignalProtocolRelaySubscriptionCallbacks;
  startRelaySubscription(): void;
  stop(): Promise<void>;
  stopRelaySubscription(): void;
  sweepResendableContentDaily(): Promise<void>;
  syncBlockedRecipientsToLinkedDevices(blocked: BlockedRecipientsSyncInput): Promise<void>;
  syncConfigurationToLinkedDevices(configuration: import('../contracts/content-adapter').ConfigurationSyncInput): Promise<void>;
  syncGroup(groupId: GroupId): Promise<DecryptedGroup>;
  syncMediaAttachmentDeleteToLinkedDevices(entry: MediaAttachmentDeleteSyncInput): Promise<void>;
  syncReadToLinkedDevices(entries: ReadSyncEntryInput[]): Promise<void>;
  syncRecipientUsernameToLinkedDevices(recipientUsername: RecipientUsernameSyncInput): Promise<void>;
  syncTaskNotificationAckToLinkedDevices(input: Omit<import('../contracts/content-adapter').TaskNotificationAckSyncInput, 'acknowledgedOnDevice'>): Promise<void>;
  syncToServer(onProgress?: ProgressCallback): Promise<void>;
  syncUsernameStateToLinkedDevices(usernameState: import('../contracts/content-adapter').UsernameStateSyncInput): Promise<void>;
  syncVerificationStateToLinkedDevices(verificationState: import('../contracts/content-adapter').VerificationStateSyncInput): Promise<void>;
  syncViewOnceOpenToLinkedDevices(entry: ViewOnceOpenSyncInput): Promise<void>;
  updateGroupAccessControl(groupId: GroupId,
    editorAci: Uint8Array,
    updates: Partial<AccessControl>): Promise<void>;
  updateGroupDescription(groupId: GroupId,
    editorAci: Uint8Array,
    description: string): Promise<void>;
  updateGroupTitle(groupId: GroupId, editorAci: Uint8Array, title: string): Promise<void>;
  uploadAttachment(data: Uint8Array,
    options: SendOptions & { mimeType: string }): Promise<import('../contracts/types').PreparedAttachmentUpload>;
  waitForStopReceiptSends(sends: Promise<void>[], ms: number): Promise<void>;
  withDeferredHooks<T>(context: SignalProtocolClientContext,
    task: (context: SignalProtocolClientContext) => Promise<T>): Promise<T>;
  initialize(retained?: RetainedIdentities): Promise<void>;
  handleDeliveryReceipt(envelope: Envelope, receipt: ParsedReceiptContent | null, ctx?: SignalProtocolClientContext): Promise<void>;
  handleTypingIndicator(envelope: Envelope, typing: ParsedTypingContent | null, ctx?: SignalProtocolClientContext): Promise<void>;
  receiveSignalProtocolRelayReceipt(receipt: SignalProtocolRelayDeliveryReceipt): Promise<void>;
  refreshRefusedSession(context: SignalProtocolClientContext, recipientUserId: string, recipientDeviceId: number): Promise<boolean>;
  sendDeliveryReceipt(recipientUserId: string, timestamps: number[], ctx?: SignalProtocolClientContext): Promise<void>;
  setSignalProtocolRelayBatching(active: boolean): void;
  receiveForCaller(envelope: IncomingEnvelope, options?: ProcessEnvelopeOptions): Promise<{ outcome: ReceiveOutcome; error?: Error }>;
}
