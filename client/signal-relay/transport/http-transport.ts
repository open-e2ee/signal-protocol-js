import { copySignalProtocolRelayResponseReference } from '../../signal-relay-wire/signal-relay-response-reference';
import { HostedSignalProtocolRelayHttpError } from '../hosted-http-error';
import { websocketUrl } from '../../../internal/platform';
import type {
  AccountIdentityProvisioning,
  AccountIdentityRotation,
  ContentKind,
  DeliveryClass,
  DeviceInfo,
  DeviceRegistration,
  Envelope,
  GroupChangeEntry,
  GroupChangePage,
  GroupMemberDevice,
  SignalProtocolRelayServer,
  SignalProtocolRelayGroupServer,
  PreKeyBundle,
  PreKeyInventory,
  PreKeyPublicationPlan,
  PreKeyUpload,
  SignalProtocolRelayConnectionState,
  SealedSenderAuth,
  Unsubscribe,
} from '../../../remote/signal-relay/types';
import { withSessionPersistLock } from '../hosted-session-lock';
import type { GroupAuthorization } from '../../../internal/groups/manager';
import type { CompositeIdentityV1, IdentityType } from '../../../keys/types';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUrlSafeBase64,
  concatBytes,
  generateRandomBytes,
  generateUuidV4,
  sha256,
} from '../../../internal/crypto';
import type { Base64, SignalProtocolLocalStore } from '../../../types';
import type { IncomingEnvelope } from '../../contracts/types';
import type { HostedSignalProtocolRelayConnection } from '../hosted-connection';
import type { HostedSignalProtocolRelayDeviceAuthentication, HostedSignalProtocolRelayManagedDeviceLinkRequest, HostedSignalProtocolRelayManagedDeviceLinkResult } from '../hosted-types';
import type { SignalProtocolRemoteObjectStore } from '../../../remote/object-store';
import { SignalProtocolRelayConnectionStateOwner } from '../../../remote/signal-relay/connection-state';
import type { HostedMailboxPage, HostedSignalProtocolRelayPushRegistration, HostedSignalProtocolRelayPushRuntime } from '../hosted-push';
import type { HostedSignalProtocolRelayPresenceRuntime } from '../presence/hosted-presence';
import type { HostedSignalProtocolRelayMemberIdentityRuntime, HostedSignalProtocolRelayMemberStatement } from '../hosted-member-identity';
import type { MemberIdentityEcho, MemberResolveResult } from '../../../internal/identity/member-text';
import { presenceHttpBody, type HostedSignalProtocolRelayPresenceRequest } from '../presence/hosted-presence-frames';
import {
  subscribeHostedMailbox,
  type MailboxAcknowledgment,
  type MailboxSubscriptionHandle,
  type PresenceSocketEvent,
} from '../hosted-mailbox-subscription';
import { HostedGroupServer } from '../hosted-groups';
import { SIGNAL_RELAY_PROOF_LABELS } from '../../signal-relay-wire/signal-relay-protocol';
import { HostedSignalProtocolRelayDeviceRevokedError, HostedSignalProtocolRelayDeviceUnknownError } from '../hosted-device-standing';
import { HostedAnonymousDelivery, HostedAnonymousDeliveryError, decodeHostedAnonymousEnvelope } from '../hosted-anonymous-delivery';
import { createAdapterSignalProtocolRelayFanOut } from '../../signal-relay-wire/signal-relay-work';
import type { BoundedFanOut } from '../../../internal/concurrency/bounded-fan-out';
import { declareRefusesRemovedDevices, markSignalProtocolRelayDeviceRefusal } from '../../signal-relay-wire/signal-relay-device-refusal';
import { onePeriodClosedRetry } from '../../signal-relay-wire/signal-relay-period-close';
import {
  declareComparesDeviceSets,
  markDeviceSetRefusal,
  parseDeviceSetRefusal,
  type DeviceSetRefusal,
} from '../../../remote/signal-relay/device-set';
import { admitRepeatRequest, markAfterRepeatedRequest, type RepeatRequest } from '../../../remote/signal-relay/request-admission';
import {
  SignalProtocolRelayReceiptInbox,
  declareSignalProtocolRelayReceiptIntake,
  decodeSignalProtocolRelayDeliveryReceipts,
  type SignalProtocolRelayDeliveryReceipt,
} from '../../signal-relay-wire/signal-relay-receipt-intake';
import { SignalProtocolRelayReceiptJoin, declareSignalProtocolRelayReceiptJoin } from '../../signal-relay-wire/signal-relay-receipt-join';
import type { HostedPreKeyStatus } from '../hosted-prekey-publication';
import { writeHostedStoreRecord } from '../hosted-store-records';
import {
  identifiedEndpoint,
  postJson,
  record,
  type JsonRecord,
} from '../../signal-relay-wire/signal-relay-http';
import {
  decodeCanonicalBase64,
  lengthPrefixed,
  text,
  uint32be,
} from '../provisioning/hosted-registration-material';
import {
  DEVICE_TOKEN_REFRESH_SECONDS,
  MAXIMUM_ACKNOWLEDGMENT_IDS,
  hasValidDeviceTokenStructure,
  isConclusiveRefusal,
  isStandingRefusal,
  withOneUncertainRetry,
  strings,
  type HostedSignalProtocolRelayTransportResultBase,
  missingDestination,
  sessionMetadataKey,
  tokenExpiration,
  requiredNumber,
  requiredString,
  encodeDeliveryWire,
  decodeDeliveryWire,
  type StoredHostedSignalProtocolRelaySession,
  type HostedDeviceDirectoryEntry,
  type HostedSignalProtocolRelayAccountDeletionSubmission,
  type HostedTransportHost,
} from './session-auth';
import { createHostedObjectStore } from './object-store-client';
import * as PreKeyClient from './prekey-client';
import * as DirectoryCache from './directory-cache';

export class HostedSignalProtocolRelayHttpTransport
  implements
    SignalProtocolRelayServer,
    HostedSignalProtocolRelayPushRuntime,
    HostedSignalProtocolRelayPresenceRuntime,
    HostedSignalProtocolRelayMemberIdentityRuntime
{
  private readonly groups: HostedGroupServer;
  public readonly groupServer: SignalProtocolRelayGroupServer;
  private readonly anonymousDelivery: HostedAnonymousDelivery;
  // The relay request bound of the client that uses this transport
  private readonly fanOut: BoundedFanOut;
  private refreshPromise?: Promise<void>;
  /**
   * The refusal of a device token refresh that named this device revoked.
   * The Relay refuses a revoked key for good, so each later call throws it
   * and sends no request.
   */
  #revoked?: HostedSignalProtocolRelayDeviceRevokedError;
  /** The time in milliseconds of the last standing check that succeeded. */
  #standingCheckedAt?: number;
  /** The standing check of each refusal, so that no caller checks it twice. */
  readonly #standingChecks = new WeakMap<object, Promise<void>>();
  private readonly destinationGenerations = new Map<string, number>();
  private readonly destinationLookups = new Map<string, Promise<unknown>>();
  private readonly ephemeralAcknowledgments = new Set<string>();
  private subscription?: MailboxSubscriptionHandle;
  private subscriptionGeneration = 0;
  private readonly connectionState = new SignalProtocolRelayConnectionStateOwner();
  private readonly presenceListeners = new Set<
    (event: PresenceSocketEvent) => void
  >();
  readonly #contactIdentityListeners = new Set<
    (userId: string, identity: CompositeIdentityV1) => void
  >();
  private readonly receiptInbox = new SignalProtocolRelayReceiptInbox();
  private readonly receiptJoin = new SignalProtocolRelayReceiptJoin();

  public constructor(
    private readonly connection: HostedSignalProtocolRelayConnection,
    private readonly storage: SignalProtocolLocalStore,
    private readonly deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication,
    private session: StoredHostedSignalProtocolRelaySession,
    private readonly persistRefreshedToken = true,
  ) {
    // The Relay refuses a removed device's mailbox on every send path before
    // its device list shows the removal, so a direct send may post first.
    declareRefusesRemovedDevices(this);
    // The Relay compares a declared device set on every send route, and
    // answers a difference with DEVICE_SET_MISMATCH or a declared
    // STALE_DEVICE.
    declareComparesDeviceSets(this);
    // The Relay sends Relay delivery receipts to the sender, and replies to
    // each acknowledgment with the messages whose receipt it owns.
    declareSignalProtocolRelayReceiptIntake(this, this.receiptInbox);
    declareSignalProtocolRelayReceiptJoin(this, this.receiptJoin);
    this.groups = new HostedGroupServer(connection);
    this.groupServer = {
      server: this.groups,
      issueAuthCredential: (userId, authorityKeyId) => this.issueAuthCredential(userId, authorityKeyId),
      issueProfileKeyCredential: (userId, request, authorityKeyId) => this.issueProfileKeyCredential(userId, request, authorityKeyId),
      setUnidentifiedAccessKey: (userId, accessKey) => this.setUnidentifiedAccessKey(userId, accessKey),
    };
    this.fanOut = createAdapterSignalProtocolRelayFanOut(this);
    this.anonymousDelivery = new HostedAnonymousDelivery(
      connection,
      this.fanOut,
      async (accountAddress, deviceId, declaredDeviceIds) => {
        const key = `${accountAddress}\0${deviceId}`;
        if (!this.destinationGenerations.has(key))
          await this.lookUpDestinations(accountAddress);
        const generation = this.destinationGenerations.get(key);
        // A declared post gets the refusal that the Relay would give, so
        // the send removes the device and posts again.
        if (generation === undefined && declaredDeviceIds !== undefined)
          throw markDeviceSetRefusal(
            new HostedAnonymousDeliveryError(409, "DEVICE_SET_MISMATCH"),
            this.directoryDeviceSetRefusal(accountAddress, declaredDeviceIds),
          );
        if (generation === undefined)
          throw missingDestination(accountAddress, deviceId);
        return { accountAddress, deviceId, generation };
      },
      (clientMessageId, request) =>
        admitRepeatRequest(this, clientMessageId, request),
      ({ accountAddress, deviceId, generation }) =>
        this.destinationRecovered(accountAddress, deviceId, generation, true),
    );
    this.objectStore = createHostedObjectStore(this.transportHost);
  }

  public get accountId(): string {
    return this.session.canonicalAccountId;
  }

  public get deviceId(): number {
    return this.session.deviceId;
  }
  public readonly objectStore: SignalProtocolRemoteObjectStore;

  private async acceptPublicationStatus(status: HostedPreKeyStatus): Promise<void> {
    return PreKeyClient.acceptPublicationStatus(this.transportHost, status);
  }

  private async persistSession(session: StoredHostedSignalProtocolRelaySession = this.session): Promise<void> {
    await writeHostedStoreRecord(this.storage, await sessionMetadataKey(this.connection), JSON.stringify(session));
  }
  private async updateSession(mutate: (current: StoredHostedSignalProtocolRelaySession) => StoredHostedSignalProtocolRelaySession, persist = true): Promise<void> {
    await withSessionPersistLock(this.storage, this.session.canonicalAccountId, this.session.deviceId, async () => {
      const next = mutate(this.session);
      if (persist) await this.persistSession(next);
      this.session = next;
    });
  }

  private async refreshToken(): Promise<void> {
    const requestedAtSeconds = Math.floor(Date.now() / 1_000);
    const nonce = await generateRandomBytes(32);
    let value: unknown;
    try {
      value = await postJson(this.connection, "/identity/token", async () => {
        const challenge = await sha256(
          concatBytes(
            SIGNAL_RELAY_PROOF_LABELS.deviceTokenRefreshChallenge,
            text(this.session.relayScopeId),
            text(this.session.canonicalAccountId),
            uint32be(this.session.deviceId),
            uint32be(this.session.generation),
            uint32be(this.session.mailboxGeneration),
            text(String(requestedAtSeconds)),
            lengthPrefixed(nonce),
          ),
        );
        const proof = await this.deviceAuthentication.signChallenge(challenge);
        return {
          accountAddress: this.session.canonicalAccountId,
          // The Relay checks this key against the keys that a recovery revoked.
          deviceAuthenticationPublicKey: bytesToBase64(
            this.deviceAuthentication.publicKey,
          ),
          deviceId: this.session.deviceId,
          deviceProof: bytesToBase64(proof),
          nonce: bytesToUrlSafeBase64(nonce),
          publishableKey: this.connection.publishableKey,
          requestedAtSeconds,
        };
      });
    } catch (error) {
      if (error instanceof HostedSignalProtocolRelayDeviceRevokedError) this.#revoked = error;
      // A token refusal names this device, so it is not a
      // `HostedSignalProtocolRelayHttpError`. A catch that reads `NOT_FOUND` as a missing
      // destination cannot take it.
      if (error instanceof HostedSignalProtocolRelayHttpError && error.code === "NOT_FOUND")
        throw copySignalProtocolRelayResponseReference(
          new HostedSignalProtocolRelayDeviceUnknownError(error.status, error.message), error,
        );
      throw error;
    }
    if (!record(value) || typeof value.deviceToken !== "string") {
      throw new Error("Signal Protocol Relay returned an invalid device token");
    }
    const { deviceToken } = value;
    await this.updateSession((current) => {
      const candidate = { ...current, deviceToken };
      const nowSeconds = Math.floor(Date.now() / 1_000);
      if (!hasValidDeviceTokenStructure(deviceToken, candidate) || tokenExpiration(deviceToken, candidate) <= Math.max(requestedAtSeconds, nowSeconds)) {
        throw new Error("Signal Protocol Relay returned an invalid device token");
      }
      return candidate;
    }, this.persistRefreshedToken);
  }

  private async token(force = false): Promise<string> {
    if (this.#revoked !== undefined) throw this.#revoked;
    const now = Math.floor(Date.now() / 1_000);
    if (
      !force &&
      tokenExpiration(this.session.deviceToken, this.session) >
        now + DEVICE_TOKEN_REFRESH_SECONDS
    ) {
      return this.session.deviceToken;
    }
    this.refreshPromise ??= this.refreshToken().finally(() => {
      this.refreshPromise = undefined;
    });
    await this.refreshPromise;
    return this.session.deviceToken;
  }

  /** @internal Submit an exact deletion intent with the private device token. */
  public async requestAccountDeletion(
    submission: HostedSignalProtocolRelayAccountDeletionSubmission,
  ): Promise<unknown> {
    return this.authenticatedPost("/identity/delete", {
      publishableKey: this.connection.publishableKey,
      operationId: submission.operationId,
      receiptVersion: 1,
      deletionStatusToken: submission.deletionStatusToken,
    });
  }

  /** Verify that the stored device authority can get a current token. */
  public async ensureAuthenticated(force = false): Promise<void> {
    await this.token(force);
  }

  /** Private-package link capability. Detached active authority never persists. */
    public async linkDevice(
    request: HostedSignalProtocolRelayManagedDeviceLinkRequest,
    storage: SignalProtocolLocalStore,
  ): Promise<HostedSignalProtocolRelayTransportResult & HostedSignalProtocolRelayManagedDeviceLinkResult> {
    return DirectoryCache.linkDevice<HostedSignalProtocolRelayHttpTransport>(
      {
        ...this.transportHost,
        createTransport: (c, s, a, sess, persist = true) =>
          new HostedSignalProtocolRelayHttpTransport(c, s, a, sess, persist),
      },
      request,
      storage,
    );
  }

  /**
   * @internal Post a device link call with the device token. On
   * TOKEN_INVALID, get a new token and post once more.
   */
  public async postSignalProtocolRelayDeviceLink(
    path: string,
    body: Readonly<Record<string, string | number>>,
  ): Promise<unknown> {
    return this.authenticatedPost(path, body);
  }

  /**
   * @internal The device list of this account, with the name and link time
   * that the Relay keeps for the own account only.
   */
    public async listOwnDevices(): Promise<readonly HostedDeviceDirectoryEntry[]> {
    return DirectoryCache.listOwnDevices(this.transportHost);
  }

  /**
   * Gets one new device token for a standing refusal, and rejects as that
   * refresh does. Each caller of the same refusal shares the one refresh.
   */
  #checkStanding(refusal: HostedSignalProtocolRelayHttpError): Promise<void> {
    let check = this.#standingChecks.get(refusal);
    if (check === undefined) {
      check = this.token(true).then(() => {
        this.#standingCheckedAt = Date.now();
      });
      this.#standingChecks.set(refusal, check);
    }
    return check;
  }

  /**
   * Post with the device token. On TOKEN_INVALID, get a new token and post
   * once more. When `beforeRepeat` rejects, no repeat starts and the
   * TOKEN_INVALID error is thrown.
   *
   * A removed device gets `NOT_FOUND` while its device token is unexpired. So
   * a `NOT_FOUND` with `retryable` false gets one standing check. When that
   * refresh throws `HostedSignalProtocolRelayDeviceRevokedError` or
   * `HostedSignalProtocolRelayDeviceUnknownError`, the post throws it. Each
   * other result throws the `NOT_FOUND`. After a check succeeds, no check
   * runs for 60 s, so a missing destination does not get a refresh for each
   * call.
   */
  private async authenticatedPost(
    path: string,
    body: JsonRecord,
    beforeRepeat?: () => Promise<void>,
  ): Promise<unknown> {
    let token = await this.token();
    try {
      return await postJson(this.connection, path, body, token);
    } catch (error) {
      if (
        isStandingRefusal(error) &&
        (this.#standingCheckedAt === undefined ||
          Date.now() - this.#standingCheckedAt >= DEVICE_TOKEN_REFRESH_SECONDS * 1_000)
      ) {
        try {
          await this.#checkStanding(error);
        } catch (failure) {
          if (
            failure instanceof HostedSignalProtocolRelayDeviceRevokedError ||
            failure instanceof HostedSignalProtocolRelayDeviceUnknownError
          )
            throw failure;
        }
      }
      if (
        !(error instanceof HostedSignalProtocolRelayHttpError) ||
        error.code !== "TOKEN_INVALID"
      ) {
        throw error;
      }
      token = await this.token(true);
      try {
        await beforeRepeat?.();
      } catch {
        throw error;
      }
      return postJson(this.connection, path, body, token);
    }
  }

  private assertCurrentIdentity(
    userId: string,
    deviceId: number,
    identityType: IdentityType = "aci",
  ): void {
    if (
      userId !== this.session.canonicalAccountId ||
      deviceId !== this.session.deviceId ||
      identityType !== "aci"
    ) {
      throw new Error(
        "Signal Protocol Relay operation crossed the current device authority",
      );
    }
  }

  /**
   * One directory lookup for each account at a time. A destination whose
   * account a lookup already reads waits for that lookup.
   */
    private lookUpDestinations(accountAddress: string): Promise<unknown> {
    return DirectoryCache.lookUpDestinations(this.transportHost, accountAddress);
  }

  /**
   * The Relay refused a post to this mailbox generation as NOT_FOUND. True
   * when a new read of the device directory lists the device at another
   * mailbox generation: a recovery replaced the device, so the refusal is
   * the stale-device refusal of the posted generation. False when the read
   * fails, or the directory does not list the device, or lists it at the
   * posted generation. The read refills the destination cache, so a repost
   * goes to the listed generation. An identified post runs in a slot of the
   * relay request bound, so it reads without a slot. A sealed post holds no
   * slot, so it reads under the bound.
   */
    private async destinationRecovered(
    userId: string,
    deviceId: number,
    postedGeneration: number,
    underBound: boolean,
  ): Promise<boolean> {
    return DirectoryCache.destinationRecovered(this.transportHost, userId, deviceId, postedGeneration, underBound);
  }

    private async directory(
    userId: string,
  ): Promise<readonly HostedDeviceDirectoryEntry[]> {
    return DirectoryCache.directory(this.transportHost, userId);
  }

  /**
   * One mailbox page. Its receipts capability holds for this pull only: a
   * page carries `receipts` only when it is true. The capability is the
   * field `signalRelayReceipts`. With `cursor`, the page starts
   * after the last message of the page that issued it. The cursor is opaque.
   * A page without `retainedWork` comes from a Relay that does not report
   * it, so the retained work after the page is unknown. A page without
   * `failedEntries` comes from a Relay that does not report the messages that
   * it could not serve.
   */
  private async pullIncoming(cursor?: string): Promise<HostedMailboxPage> {
    const value = await this.authenticatedPost("/mailbox/pull", {
      publishableKey: this.connection.publishableKey,
      ...(cursor === undefined ? {} : { cursor }),
    });
    const invalid = "Signal Protocol Relay returned an invalid mailbox page";
    if (!record(value)) throw new Error(invalid);
    const receiptsCapability = value.signalRelayReceipts;
    if (
      !Array.isArray(value.messages) ||
      (receiptsCapability !== undefined &&
        typeof receiptsCapability !== "boolean") ||
      (value.receipts !== undefined && receiptsCapability !== true) ||
      (value.nextCursor !== undefined &&
        (typeof value.nextCursor !== "string" || value.nextCursor === "")) ||
      (value.retainedWork !== undefined &&
        typeof value.retainedWork !== "boolean") ||
      (value.failedEntries !== undefined &&
        (!Array.isArray(value.failedEntries) ||
          !value.failedEntries.every(
            (entry) =>
              record(entry) &&
              typeof entry.messageId === "string" &&
              entry.messageId !== "" &&
              typeof entry.reason === "string",
          )))
    ) {
      throw new Error(invalid);
    }
    return {
      messages: value.messages.map((candidate) =>
        this.incomingEnvelope(candidate),
      ),
      receipts:
        value.receipts === undefined
          ? []
          : decodeSignalProtocolRelayDeliveryReceipts(value.receipts),
      ...(value.nextCursor === undefined
        ? {}
        : { nextCursor: value.nextCursor }),
      ...(value.retainedWork === undefined
        ? {}
        : { retainedWork: value.retainedWork }),
      ...(value.failedEntries === undefined
        ? {}
        : {
            failedEntries: (value.failedEntries as Record<string, unknown>[]).map(
              ({ messageId, reason }) => ({
                messageId: messageId as string,
                reason: reason as string,
              }),
            ),
          }),
    };
  }

  /** One retained mailbox message, from a pull page or a `durable-message` frame. */
  private incomingEnvelope(candidate: unknown): IncomingEnvelope {
    if (!record(candidate) || !record(candidate.sender)) {
      throw new Error("Signal Protocol Relay returned an invalid mailbox message");
    }
    const decoded = this.decodeMailboxEnvelope(candidate);
    const messageId = requiredString(candidate, "messageId");
    // The Relay message ID is the client message ID of the sender, and it
    // is the ID of the envelope. The decoded wire never sets either.
    return {
      ...decoded,
      id: messageId,
      clientMessageId: messageId,
      serverTimestamp: requiredNumber(candidate, "enqueuedAt"),
    };
  }

  private decodeMailboxEnvelope(candidate: JsonRecord) {
    if (!record(candidate.sender))
      throw new Error("Signal Protocol Relay mailbox sender is invalid");
    const encoded = decodeCanonicalBase64(
      candidate.envelope,
      "Mailbox envelope",
    );
    const anonymous =
      candidate.sender.accountId === "" && candidate.sender.deviceId === 0;
    if (anonymous)
      return {
        ...decodeHostedAnonymousEnvelope(encoded),
        senderUserId: "",
        senderDeviceId: 0,
      };
    const senderDeviceId = requiredNumber(candidate.sender, "deviceId");
    if (senderDeviceId < 1)
      throw new Error("Signal Protocol Relay mailbox sender is invalid");
    return {
      ...decodeDeliveryWire(encoded),
      senderUserId: requiredString(candidate.sender, "accountId"),
      senderDeviceId,
    };
  }

    public async fetchSenderCertificate(deviceId: number): Promise<string> {
    return DirectoryCache.fetchSenderCertificate(this.transportHost, deviceId);
  }

    public async setUnidentifiedAccessKey(
    userId: string,
    accessKey: Uint8Array,
  ): Promise<void> {
    return DirectoryCache.setUnidentifiedAccessKey(this.transportHost, userId, accessKey);
  }

    public async sendMultiRecipientUnidentified(
    sentMessageBase64: string,
    auth: SealedSenderAuth,
    timestamp: number,
    deliveryClass: DeliveryClass,
    recipientUserIds?: string[],
    clientMessageId?: string,
    operationEpochMilliseconds?: number,
    contentKind?: ContentKind,
    deviceSets?: readonly { userId: string; deviceIds: readonly number[] }[],
  ) {
    return DirectoryCache.sendMultiRecipientUnidentified(this.transportHost, sentMessageBase64, auth, timestamp, deliveryClass, recipientUserIds, clientMessageId, operationEpochMilliseconds, contentKind, deviceSets);
  }

  /** Drops the cached mailbox generations of each named account. */
    private forgetDestinationGenerations(
    accounts: readonly { readonly userId: string }[],
  ): void {
    return DirectoryCache.forgetDestinationGenerations(this.transportHost, accounts);
  }

  /**
   * The refusal that the Relay would give a declared post whose device the
   * directory does not list: the declared set differs from the directory.
   * The directory read just before it filled the cache for the account.
   */
    private directoryDeviceSetRefusal(
    userId: string,
    declaredDeviceIds: readonly number[],
  ): DeviceSetRefusal {
    return DirectoryCache.directoryDeviceSetRefusal(this.transportHost, userId, declaredDeviceIds);
  }

  /**
   * Acknowledges messages and Relay receipts over HTTP. The response lists,
   * in `receipted`, each message whose delivery receipt the Relay owns.
   */
  private async acknowledge(
    messageIds: readonly string[],
    receiptIds: readonly string[] = [],
  ): Promise<MailboxAcknowledgment> {
    const value = await this.authenticatedPost("/mailbox/acknowledge", {
      messageIds: [...messageIds],
      ...(receiptIds.length === 0 ? {} : { receiptIds: [...receiptIds] }),
      publishableKey: this.connection.publishableKey,
    });
    if (
      !record(value) ||
      requiredNumber(value, "acknowledged") < 0 ||
      (value.receipted !== undefined && !strings(value.receipted)) ||
      (value.receiptsAcknowledged !== undefined &&
        (!Number.isSafeInteger(value.receiptsAcknowledged) ||
          (value.receiptsAcknowledged as number) < 0))
    ) {
      throw new Error("Signal Protocol Relay returned an invalid acknowledgment");
    }
    return {
      receipted: (value.receipted as string[] | undefined) ?? [],
      acknowledged: value.acknowledged as number,
      receiptsAcknowledged: (value.receiptsAcknowledged as number | undefined) ?? 0,
    };
  }

  /**
   * Acknowledges over HTTP, and gives each message the reply: the response,
   * or a failed acknowledgment when the request fails.
   */
  private async acknowledgeAndAnswer(
    messageIds: readonly string[],
    receiptIds: readonly string[] = [],
  ): Promise<void> {
    let receipted: readonly string[];
    try {
      ({ receipted } = await this.acknowledge(messageIds, receiptIds));
    } catch (error) {
      for (const messageId of messageIds)
        this.receiptJoin.settle(messageId, false);
      throw error;
    }
    for (const messageId of messageIds)
      this.receiptJoin.settle(messageId, receipted.includes(messageId));
  }

  public async registerPush(
    registration: HostedSignalProtocolRelayPushRegistration,
  ): Promise<void> {
    const value = await this.authenticatedPost("/push/register", {
      ...registration,
      publishableKey: this.connection.publishableKey,
    });
    if (value !== undefined) {
      throw new Error("Signal Protocol Relay returned an invalid push result");
    }
  }

  public async removePush(): Promise<void> {
    const value = await this.authenticatedPost("/push/remove", {
      publishableKey: this.connection.publishableKey,
    });
    if (value !== undefined) {
      throw new Error("Signal Protocol Relay returned an invalid push result");
    }
  }

    public statementAssertionRequest(): {
    readonly environment: 'sandbox' | 'production';
    readonly publishableKey: string;
    readonly purpose: 'refresh';
    readonly assurance: 'normal';
  } {
    return DirectoryCache.statementAssertionRequest(this.transportHost);
  }

    public async readCurrentMember(): Promise<MemberIdentityEcho | null> {
    return DirectoryCache.readCurrentMember(this.transportHost);
  }

    public async resolveMembers(
    subjects: readonly string[],
  ): Promise<readonly MemberResolveResult[]> {
    return DirectoryCache.resolveMembers(this.transportHost, subjects);
  }

  private memberStatementPersistGeneration = 0;
  private memberIdentityPersistChain: Promise<void> = Promise.resolve();

    public async issueMemberStatement(
    assertion: string,
    shouldCommit?: () => boolean,
  ): Promise<HostedSignalProtocolRelayMemberStatement> {
    return DirectoryCache.issueMemberStatement(this.transportHost, assertion, shouldCommit);
  }

  public get presenceScope(): string {
    return this.session.relayScopeId;
  }

  public get signalRelayScopeId(): string {
    return this.session.relayScopeId;
  }

  public get presenceStore(): Pick<
    SignalProtocolLocalStore,
    "getMetadata" | "setMetadata" | "compareAndSetMetadata"
  > {
    return this.storage;
  }

  /** The live mailbox socket, or `undefined` while no subscription runs. */
  public get presenceSocket(): MailboxSubscriptionHandle | undefined {
    return this.subscription;
  }

  /** Receives the presence events of the newest subscription's socket. */
  public subscribePresenceSocket(
    listener: (event: PresenceSocketEvent) => void,
  ): Unsubscribe {
    this.presenceListeners.add(listener);
    return () => {
      this.presenceListeners.delete(listener);
    };
  }

  /** Posts one presence request, for a wake client with no socket. */
  public postPresence(request: HostedSignalProtocolRelayPresenceRequest): Promise<unknown> {
    return this.authenticatedPost(
      "/presence",
      presenceHttpBody(this.connection.publishableKey, request),
    );
  }

  /**
   * @internal The relay scope ID of the session, as the Relay sent it. The
   * identity log tree head signature covers it.
   */
  public get identityLogScope(): string {
    return this.session.relayScopeId;
  }

  /**
   * @internal Posts one identity log read with the publishable key, and
   * returns the response body. The reads send no device token.
   */
  public postIdentityLog(path: string, body: JsonRecord): Promise<unknown> {
    return postJson(this.connection, path, {
      ...body,
      publishableKey: this.connection.publishableKey,
    });
  }

  /**
   * @internal Gets each identity that a directory read or a prekey bundle
   * fetch returned. A listener error does not reach the caller of the read.
   */
  public observeContactIdentity(
    listener: (userId: string, identity: CompositeIdentityV1) => void,
  ): Unsubscribe {
    this.#contactIdentityListeners.add(listener);
    return () => {
      this.#contactIdentityListeners.delete(listener);
    };
  }

  #fetchedContactIdentity(userId: string, identity: CompositeIdentityV1): void {
    for (const listener of [...this.#contactIdentityListeners]) {
      try {
        listener(userId, identity);
      } catch {
        // The key transparency check never changes the result of a read.
      }
    }
  }

  public async pullMailbox(cursor?: string): Promise<HostedMailboxPage> {
    return this.pullIncoming(cursor);
  }

  /**
   * Acknowledges one pull page. The Relay takes at most 100 ids in each list,
   * so receipt ids past the first 100 leave in further requests.
   */
  public async acknowledgeMailbox(
    messageIds: readonly string[],
    receiptIds: readonly string[],
  ): Promise<void> {
    const total = Math.max(messageIds.length, receiptIds.length);
    if (total === 0) return;
    for (let start = 0; start < total; start += MAXIMUM_ACKNOWLEDGMENT_IDS) {
      const msgChunk = messageIds.slice(start, start + MAXIMUM_ACKNOWLEDGMENT_IDS);
      const rcptChunk = receiptIds.slice(start, start + MAXIMUM_ACKNOWLEDGMENT_IDS);
      if (msgChunk.length > 0) await this.acknowledgeAndAnswer(msgChunk, rcptChunk);
      else await this.acknowledge([], rcptChunk);
    }
  }

  public receiveSignalProtocolRelayReceipt(receipt: SignalProtocolRelayDeliveryReceipt): Promise<void> {
    return this.receiptInbox.handOff(receipt);
  }

  public async send(
    envelope: Envelope,
  ): Promise<{ messageId: string; serverTimestamp: number }> {
    if (
      envelope.senderUserId !== this.session.canonicalAccountId ||
      envelope.senderDeviceId !== this.session.deviceId ||
      envelope.clientMessageId === ''
    ) {
      throw new Error(
        "Signal Protocol Relay send authority or operation ID is invalid",
      );
    }
    const messageId = envelope.clientMessageId ?? await generateUuidV4();
    const key = `${envelope.targetUserId}\0${String(envelope.targetDeviceId)}`;
    let generation = this.destinationGenerations.get(key);
    if (generation === undefined) {
      await this.directory(envelope.targetUserId);
      generation = this.destinationGenerations.get(key);
    }
    if (generation === undefined && envelope.declaredDeviceIds !== undefined) {
      throw markDeviceSetRefusal(
        new HostedSignalProtocolRelayHttpError(
          409,
          "DEVICE_SET_MISMATCH",
          "The declared device set differs from the device directory",
        ),
        this.directoryDeviceSetRefusal(
          envelope.targetUserId,
          envelope.declaredDeviceIds,
        ),
      );
    }
    if (generation === undefined)
      throw missingDestination(envelope.targetUserId, envelope.targetDeviceId);
    const deviceSets =
      envelope.declaredDeviceIds === undefined
        ? undefined
        : [
            {
              accountAddress: envelope.targetUserId,
              deviceIds: [...envelope.declaredDeviceIds],
            },
          ];
    let value: unknown;
    let uncertainRepeat = false;
    // Each repeat request meets the checks that the owner of the post
    // registered under its message ID, and names its device and the answer
    // that it follows.
    const beforeRepeat = (after: RepeatRequest["after"]) => () =>
      admitRepeatRequest(this, messageId, {
        userId: envelope.targetUserId,
        deviceId: envelope.targetDeviceId,
        after,
      });
    const repeatAfterUncertain = async (): Promise<void> => {
      await beforeRepeat("uncertain")();
      uncertainRepeat = true;
    };
    // A PERIOD_CLOSED answer proves that the Relay stored nothing, so the
    // same request goes once more, in the next period.
    const periodClosedRetry = onePeriodClosedRetry();
    try {
      value = await withOneUncertainRetry(envelope.deliveryClass, () =>
        periodClosedRetry(() => this.authenticatedPost("/delivery/send", {
          contentKind: envelope.contentKind ?? "message",
          deliveryClass: envelope.deliveryClass,
          destination: {
            accountAddress: envelope.targetUserId,
            deviceId: envelope.targetDeviceId,
            generation,
          },
          envelope: bytesToBase64(encodeDeliveryWire(envelope)),
          messageId,
          operationEpochMilliseconds:
            envelope.operationEpochMilliseconds ?? envelope.timestamp,
          publishableKey: this.connection.publishableKey,
          ...(envelope.recipientRegistrationId === undefined
            ? {}
            : { recipientRegistrationId: envelope.recipientRegistrationId }),
          ...(deviceSets === undefined ? {} : { deviceSets }),
        }, beforeRepeat("token")), beforeRepeat("period-closed")),
      repeatAfterUncertain);
    } catch (error) {
      // After an uncertain answer, the first request can have stored the
      // copy, so the answer to the repeat tells nothing about the post.
      const answer = <T>(failure: T): T =>
        uncertainRepeat ? markAfterRepeatedRequest(failure) : failure;
      const device = {
        userId: envelope.targetUserId,
        deviceId: envelope.targetDeviceId,
      };
      if (deviceSets !== undefined && error instanceof HostedSignalProtocolRelayHttpError) {
        const refusal = parseDeviceSetRefusal(error.code, error.data?.details);
        if (refusal !== undefined) {
          this.forgetDestinationGenerations(refusal.accounts);
          throw answer(markDeviceSetRefusal(error, refusal));
        }
      }
      const staleDevice = (stale: HostedSignalProtocolRelayHttpError) =>
        answer(
          markSignalProtocolRelayDeviceRefusal(
            copySignalProtocolRelayResponseReference(new HostedSignalProtocolRelayHttpError(stale.status, "STALE_DEVICE", stale.message, {
              data: {
                code: "STALE_DEVICE",
                message: stale.message,
                reason: "device_reinstalled",
                staleDevices: [envelope.targetDeviceId],
              },
              retryable: stale.retryable,
            }), stale),
            { code: "STALE_DEVICE", ...device },
          ),
        );
      if (
        error instanceof HostedSignalProtocolRelayHttpError &&
        error.code === "STALE_DEVICE"
      ) {
        throw staleDevice(error);
      }
      // Only the Relay's own error body names NOT_FOUND. A 404 without it
      // fails to parse or carries no code, so it is not a device refusal.
      if (error instanceof HostedSignalProtocolRelayHttpError && error.code === "NOT_FOUND") {
        // A recovery retired the posted generation. As for a stale device,
        // the send archives the session and posts to the recovered device.
        // A declared post gets the declared STALE_DEVICE that the Relay
        // gives for a changed registration.
        if (
          await this.destinationRecovered(
            envelope.targetUserId,
            envelope.targetDeviceId,
            generation,
            false,
          )
        ) {
          const stale = staleDevice(error);
          throw deviceSets === undefined
            ? stale
            : markDeviceSetRefusal(stale, {
                kind: "stale",
                accounts: [
                  {
                    userId: envelope.targetUserId,
                    staleDeviceIds: [envelope.targetDeviceId],
                  },
                ],
              });
        }
        throw answer(
          markSignalProtocolRelayDeviceRefusal(error, { code: "NOT_FOUND", ...device }),
        );
      }
      throw answer(error);
    }
    if (
      !record(value) ||
      requiredString(value, "messageId") !== messageId ||
      (value.duplicate !== undefined && typeof value.duplicate !== "boolean") ||
      (value.expiresAt !== undefined &&
        (!Number.isSafeInteger(value.expiresAt) ||
          (value.expiresAt as number) <= 0)) ||
      (value.deviceSetChecked !== undefined &&
        value.deviceSetChecked !== true) ||
      (value.needsSync !== undefined && typeof value.needsSync !== "boolean")
    ) {
      throw new Error("Signal Protocol Relay returned an invalid delivery receipt");
    }
    // An ephemeral receipt carries neither field, so each one is optional.
    // After an uncertain answer, the first request can have stored the copy
    // that the repeat finds, so the repeat's duplicate tells nothing.
    return {
      messageId,
      serverTimestamp:
        typeof value.enqueuedAt === "number"
          ? value.enqueuedAt
          : envelope.timestamp,
      ...(typeof value.duplicate === "boolean" && !uncertainRepeat
        ? { duplicate: value.duplicate }
        : {}),
      ...(typeof value.expiresAt === "number"
        ? { expiresAt: value.expiresAt }
        : {}),
      ...(value.deviceSetChecked === true ? { deviceSetChecked: true } : {}),
      ...(typeof value.needsSync === "boolean"
        ? { needsSync: value.needsSync }
        : {}),
    };
  }

  public subscribe(
    userId: string,
    deviceId: number,
    onEnvelope: (envelope: Envelope) => void | Promise<void>,
    options?: { onBatchStart?: () => void; onBatchEnd?: () => void },
  ): Unsubscribe {
    this.assertCurrentIdentity(userId, deviceId);
    // Only the newest subscription reports the connection state; bump
    // generation before unsubscribing prior so prior's stop event is ignored.
    const generation = ++this.subscriptionGeneration;
    const prior = this.subscription;
    this.subscription = undefined;
    prior?.unsubscribe();
    const subscription = subscribeHostedMailbox({
      ...options,
      onConnectionState: (state, reason) => {
        if (generation === this.subscriptionGeneration)
          this.connectionState.move(state, reason);
      },
      onPresence: (event) => {
        if (generation !== this.subscriptionGeneration) return;
        // A listener that throws does not reach the socket's frame handling.
        for (const listener of [...this.presenceListeners]) {
          try {
            listener(event);
          } catch (error) {
            queueMicrotask(() => {
              throw error;
            });
          }
        }
      },
      authenticate: async () => {
        const previous = this.session.deviceToken;
        const token = await this.token();
        const url = websocketUrl(
          `${identifiedEndpoint(this.connection)}/mailbox/connect`,
          [["publishableKey", this.connection.publishableKey]],
        );
        return { url, token, refreshed: token !== previous };
      },
      isConclusiveRefusal,
      // A removed device gets `NOT_FOUND` on each bearer route while its
      // device token is unexpired, and `DEVICE_REVOKED` only on the token
      // refresh. A refresh refusal is typed, so it names the standing. The
      // pull shares the check that its post already ran. The 60 s limit of
      // the post does not apply here, because this refusal stops the
      // subscription.
      checkStanding: async (refusal) => {
        if (isStandingRefusal(refusal)) await this.#checkStanding(refusal);
      },
      decodeDurable: (message) => this.incomingEnvelope(message) as Envelope,
      pull: async (cursor) => {
        const { messages, receipts, nextCursor, retainedWork, failedEntries } =
          await this.pullIncoming(cursor);
        return {
          messages: messages as readonly Envelope[],
          receipts,
          ...(nextCursor === undefined ? {} : { nextCursor }),
          ...(retainedWork === undefined ? {} : { retainedWork }),
          ...(failedEntries === undefined ? {} : { failedEntries }),
        };
      },
      acknowledge: (messageIds, receiptIds) =>
        this.acknowledge(messageIds, receiptIds),
      receive: onEnvelope,
      receiveReceipt: (receipt) => this.receiptInbox.handOff(receipt),
      onAcknowledgmentReply: (messageId, receipted) =>
        this.receiptJoin.settle(messageId, receipted),
      receiveEphemeral: async (candidate, current) => {
        if (!record(candidate) || !record(candidate.sender))
          throw new Error("Invalid ephemeral mailbox message.");
        const wire = this.decodeMailboxEnvelope(candidate);
        const messageId = requiredString(candidate, "messageId");
        const envelope: Envelope = {
          ...wire,
          id: messageId,
          clientMessageId: messageId,
          deliveryClass: "ephemeral",
          targetUserId: this.session.canonicalAccountId,
          targetDeviceId: this.session.deviceId,
        };
        if (!current()) return messageId;
        this.ephemeralAcknowledgments.add(messageId);
        try {
          await onEnvelope(envelope);
        } finally {
          this.ephemeralAcknowledgments.delete(messageId);
        }
        return messageId;
      },
    });
    this.subscription = subscription;
    return () => {
      if (this.subscription === subscription) this.subscription = undefined;
      subscription.unsubscribe();
    };
  }

  public get relayConnectionState(): SignalProtocolRelayConnectionState {
    return this.connectionState.current;
  }

  public subscribeRelayConnectionState(
    listener: (state: SignalProtocolRelayConnectionState) => void,
  ): Unsubscribe {
    return this.connectionState.subscribe(listener);
  }

  /**
   * Acknowledges over the live mailbox socket when one exists, in one frame per
   * drained burst, and over HTTP otherwise.
   */
  public async markDelivered(envelopeId: string): Promise<void> {
    if (this.ephemeralAcknowledgments.has(envelopeId)) return;
    const subscription = this.subscription;
    if (subscription?.acknowledge(envelopeId) === true) return;
    const send = () => this.acknowledgeAndAnswer([envelopeId]);
    await (subscription === undefined
      ? send()
      : subscription.acknowledgeOverHttp(send));
  }

    public async getDevices(userId: string): Promise<DeviceInfo[]> {
    return DirectoryCache.getDevices(this.transportHost, userId);
  }

    public async getActiveDevices(userId: string): Promise<GroupMemberDevice[]> {
    return DirectoryCache.getActiveDevices(this.transportHost, userId);
  }

    public async provisionIdentityKey(
    request: AccountIdentityProvisioning,
  ): Promise<void> {
    return PreKeyClient.provisionIdentityKey(this.transportHost, request);
  }

    public async getIdentityKey(
    userId: string,
    identityType: IdentityType = "aci",
  ): Promise<CompositeIdentityV1 | null> {
    return PreKeyClient.getIdentityKey(this.transportHost, userId, identityType);
  }

    public async uploadPreKeys(
    userId: string,
    deviceId: number,
    keys: PreKeyUpload[],
    identityType: IdentityType = "aci",
  ): Promise<void> {
    return PreKeyClient.uploadPreKeys(this.transportHost, userId, deviceId, keys, identityType);
  }

    public async fetchPreKeyBundle(
    userId: string,
    deviceId: number,
    _fetcherUserId?: string,
    identityType: IdentityType = "aci",
  ): Promise<PreKeyBundle | null> {
    return PreKeyClient.fetchPreKeyBundle(this.transportHost, userId, deviceId, _fetcherUserId, identityType);
  }

    public async getPreKeyInventory(
    userId: string,
    deviceId: number,
    identityType: IdentityType = "aci",
  ): Promise<PreKeyInventory> {
    return PreKeyClient.getPreKeyInventory(this.transportHost, userId, deviceId, identityType);
  }

    public async publishPlannedPreKeys(
    userId: string,
    deviceId: number,
    plan: PreKeyPublicationPlan,
    identityType: IdentityType = "aci",
  ): Promise<void> {
    return PreKeyClient.publishPlannedPreKeys(this.transportHost, userId, deviceId, plan, identityType);
  }

    public async getPreKeyCount(
    userId: string,
    deviceId: number,
    type: "ec" | "kem",
    identityType: IdentityType = "aci",
  ): Promise<number> {
    return PreKeyClient.getPreKeyCount(this.transportHost, userId, deviceId, type, identityType);
  }

    public async getEcSignedPreKeyMetadata(
    userId: string,
    deviceId: number,
    identityType: IdentityType = "aci",
  ) {
    return PreKeyClient.getEcSignedPreKeyMetadata(this.transportHost, userId, deviceId, identityType);
  }

    public async getKemLastResortPreKeyMetadata(
    userId: string,
    deviceId: number,
    identityType: IdentityType = "aci",
  ) {
    return PreKeyClient.getKemLastResortPreKeyMetadata(this.transportHost, userId, deviceId, identityType);
  }

    public async clearStaleKemPreKeys(
    userId: string,
    deviceId: number,
    identityType: IdentityType = "aci",
  ): Promise<{ cleared: number }> {
    return PreKeyClient.clearStaleKemPreKeys(this.transportHost, userId, deviceId, identityType);
  }

    public async rotateIdentityKey(
    _request: AccountIdentityRotation,
  ): Promise<void> {
    return PreKeyClient.rotateIdentityKey(this.transportHost, _request);
  }

    public async registerDevice(
    _userId: string,
    _device: DeviceRegistration,
  ): Promise<number> {
    return DirectoryCache.registerDevice(this.transportHost, _userId, _device);
  }
    public async removeDevice(_userId: string, _deviceId: number): Promise<void> {
    return DirectoryCache.removeDevice(this.transportHost, _userId, _deviceId);
  }
  public async createGroupState(
    groupId: Uint8Array,
    state: Uint8Array,
    authorization: GroupAuthorization,
  ): Promise<void> {
    return this.groups.createGroup(groupId, state, authorization);
  }
  public async getGroupState(
    groupId: Uint8Array,
    authorization: GroupAuthorization,
    version?: number,
  ): Promise<{
    encryptedState: Uint8Array;
    version: number;
    baselineSignature: Uint8Array;
  } | null> {
    return this.groups.getGroup(groupId, authorization, version);
  }
  public async getGroupJoinInfo(
    groupId: Uint8Array,
    password: Uint8Array,
    authorization: GroupAuthorization,
  ): Promise<{ encryptedJoinInfo: Uint8Array; version: number } | null> {
    return this.groups.getGroupJoinInfo(groupId, password, authorization);
  }
  public async getGroupChanges(
    groupId: Uint8Array,
    fromVersion: number,
    authorization: GroupAuthorization,
  ): Promise<GroupChangePage> {
    return this.groups.getGroupChanges(groupId, fromVersion, authorization);
  }
  public async submitGroupChange(
    groupId: Uint8Array,
    expectedVersion: number,
    actions: Uint8Array,
    password: Uint8Array,
    authorization: GroupAuthorization,
  ): Promise<GroupChangeEntry> {
    if (arguments.length !== 5)
      throw new Error(
        "INVALID_REQUEST: Group change submission must not carry an epoch",
      );
    return this.groups.submitGroupChange(
      groupId,
      expectedVersion,
      actions,
      password,
      authorization,
    );
  }
  public async issueAuthCredential(userId: string, authorityKeyId?: string): Promise<Uint8Array> {
    this.assertCurrentIdentity(userId, this.session.deviceId);
    return this.groupCredential("auth", { authorityKeyId });
  }
  public async refreshGroupSendEndorsements(groupId: Uint8Array, authorization: GroupAuthorization): Promise<{ endorsements: Uint8Array; expiration: number }> {
    return this.groups.refreshGroupSendEndorsements(groupId, authorization);
  }
  public async issueProfileKeyCredential(userId: string, request: Uint8Array, authorityKeyId?: string): Promise<Uint8Array> {
    this.assertCurrentIdentity(userId, this.session.deviceId);
    if (request.byteLength !== 160) throw new Error("Invalid blinded profile credential request");
    return this.groupCredential("profile-key", { authorityKeyId, blindedRequest: bytesToBase64(request) });
  }
  private async groupCredential(kind: "auth" | "profile-key", request: JsonRecord): Promise<Uint8Array> {
    if (typeof request.authorityKeyId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(request.authorityKeyId))
      throw new Error("Managed group credentials require a verified authority selection");
    const value = await this.authenticatedPost(`/groups/credentials/${kind}`, {
      publishableKey: this.connection.publishableKey, ...request,
    });
    if (!record(value) || Object.keys(value).length !== 1 || typeof value.credential !== "string")
      throw new Error("Relay returned an invalid group credential");
    try {
      const credential = base64ToBytes(value.credential as Base64);
      if (credential.byteLength < 1 || credential.byteLength > 2048 || bytesToBase64(credential) !== value.credential)
        throw new Error("Invalid credential encoding");
      return credential;
    } catch {
      throw new Error("Relay returned an invalid group credential");
    }
  }


  private get transportHost(): HostedTransportHost {
    const self = this;
    return {
      get connection() { return self.connection; },
      get storage() { return self.storage; },
      get deviceAuthentication() { return self.deviceAuthentication; },
      get session() { return self.session; },
      get fanOut() { return self.fanOut; },
      get anonymousDelivery() { return self.anonymousDelivery; },
      get destinationGenerations() { return self.destinationGenerations; },
      get destinationLookups() { return self.destinationLookups; },
      get memberStatementPersistGeneration() { return self.memberStatementPersistGeneration; },
      set memberStatementPersistGeneration(v) { self.memberStatementPersistGeneration = v; },
      get memberIdentityPersistChain() { return self.memberIdentityPersistChain; },
      set memberIdentityPersistChain(v) { self.memberIdentityPersistChain = v; },
      token: (force) => this.token(force),
      authenticatedPost: (p, b, r) => this.authenticatedPost(p, b, r),
      assertCurrentIdentity: (u, d, t) => this.assertCurrentIdentity(u, d, t),
      updateSession: (mutate, persist) => this.updateSession(mutate, persist),
      lookUpDestinations: (a) => this.lookUpDestinations(a),
      fetchedContactIdentity: (u, id) => this.#fetchedContactIdentity(u, id),
      createTransport: (c, s, a, sess, persist = true) =>
        new HostedSignalProtocolRelayHttpTransport(c, s, a, sess, persist),
    };
  }
}

export type HostedSignalProtocolRelayTransportResult =
  HostedSignalProtocolRelayTransportResultBase<HostedSignalProtocolRelayHttpTransport>;

export {
  hostedSignalProtocolRelayAccountScopeDigest,
  encodeDeliveryWire,
  type HostedDeviceDirectoryEntry,
  type HostedSignalProtocolRelayTransportBootstrapRequest,
  type HostedSignalProtocolRelayAccountDeletionSubmission,
} from './session-auth';
