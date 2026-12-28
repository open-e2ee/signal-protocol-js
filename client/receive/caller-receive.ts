/**
 * Caller-driven receive operations for DefaultSignalProtocolClient.
 *
 * Extracted from client/client.ts so caller receive admission, decryption,
 * pending-receive inspection, and explicit completion have one owner.
 */

import type { Ciphertext } from '../../keys';
import { base64ToBytes } from '../../internal/crypto';
import { extractGroupId } from '../../internal/groups';
import { utf8Decode } from '../../internal/platform';
import { SealedSenderContentType } from '../../internal/protocol/sealed-sender/types';
import type { SenderKeyManager } from '../../internal/protocol/sender-keys';
import {
  isSignalProtocolRelayOrigin,
  RECEIVE_WORK_DEFAULT_LIMIT,
  reportedReceiveWorkOrigin,
} from '../../local/store/receive-work';
import { deliveredEnvelopeFingerprint } from '../../local/store/received-content';
import type { Logger } from '../../logger';
import type { Envelope } from '../../remote/signal-relay/types';
import {
  EncryptionError,
  EncryptionErrorCode,
  type ReceiveWorkQuery,
  type ReceiveWorkRecord,
  type SignalProtocolLocalStore,
} from '../../types';
import { ProtocolAddress } from '../../types/address';
import type { SealedSenderConfig } from '../config';
import type { GroupContentContext, SignalProtocolContentAdapter } from '../contracts/content-adapter';
import {
  envelopeCiphertextBytes,
  receiveRefusal,
  reportReceiveRefusal,
} from './delivery-error';
import type { SignalProtocolClientHooks } from '../contracts/event-hooks';
import {
  classifyGroupContent,
  groupOfContext,
  GroupReceiveRefusedError,
} from '../groups/group-receive-authorization';
import type { GroupSenderKeyOperations } from '../groups/group-sender-key-operations';
import * as GroupOps from '../groups/groups';
import * as MessageOps from '../send/messages';
import { createReceiveCommit } from './receive-work-seed';
import {
  awaitReceiveCompletion,
  blockReceiveWork,
  completeReceiveWork,
  denyReceiveWork,
  type ReceiveQueue,
} from './receive-queue';
import { receiveExpiresAt } from './receive-expiry';
import { isPartialCommitKyberPreKeyUse, isRetryableDecryptionError } from '../retry/retry-utils';
import { receiveInRetryFamily, type RetryFamilyReceive } from '../retry/retry-family';
import {
  envelopeTypeForContent,
  SealedRetryRequestReceived,
  unsealMessage,
} from '../cipher/sealed-sender';
import * as SignalProtocolRelaySubscriptionOps from './signal-relay-subscription';
import {
  sortEnvelopesForDecryption,
  type SignalProtocolServiceCipher,
} from '../cipher/service-cipher';
import type {
  IncomingEnvelope,
  PendingReceive,
  ProcessEnvelopeOptions,
  ProcessedReceive,
  ReceiveOutcome,
  SignalProtocolClientContext,
} from '../contracts/types';

export interface CallerReceiveHost {
  readonly userId: string;
  readonly deviceId: number;
  readonly storage: SignalProtocolLocalStore;
  readonly ctx: SignalProtocolClientContext;
  readonly cipher: SignalProtocolServiceCipher;
  readonly receiveQueue: ReceiveQueue;
  readonly contentAdapter: SignalProtocolContentAdapter;
  readonly senderKeyManager: SenderKeyManager;
  readonly groupSenderKeys: GroupSenderKeyOperations;
  readonly hooks: SignalProtocolClientHooks;
  readonly logger: Required<Logger>;
  readonly sealedSender?: SealedSenderConfig;
  markMessageDeliveredSilently(
    messageId: string | undefined,
    options?: ProcessEnvelopeOptions
  ): Promise<void>;
  sendRetryRequestInternal(
    envelope: IncomingEnvelope,
    error: Error,
    family: RetryFamilyReceive,
    receiveId: string | undefined,
    options?: ProcessEnvelopeOptions
  ): Promise<void>;
  receiveForCaller(
    envelope: IncomingEnvelope,
    options: ProcessEnvelopeOptions | undefined
  ): Promise<{ outcome: ReceiveOutcome; error?: Error }>;
}

/** The reason of a `denied` receive outcome. */
export function receiveDenialReason(error: Error): string {
  if (error instanceof GroupReceiveRefusedError) return error.reason;
  if (error instanceof EncryptionError) return error.code;
  return 'invalid';
}

/** The Relay envelope of an envelope that the application passed. */
export function signalRelayEnvelopeOf(
  userId: string,
  deviceId: number,
  envelope: IncomingEnvelope
): Envelope {
  return {
    ...envelope,
    targetUserId: userId,
    targetDeviceId: deviceId,
    deliveryClass: 'user-visible',
    messageType: (envelope.messageType ?? 'ciphertext') as Envelope['messageType'],
  };
}

/** Complete a helper receive: delete its receive record and mark its envelope processed. */
export async function completeCallerReceive(
  host: CallerReceiveHost,
  messageId: string
): Promise<void> {
  let after: ReceiveWorkQuery['after'];
  for (;;) {
    const page = await host.storage.listReceiveWork({
      stage: 'awaiting-completion',
      ...(after !== undefined && { after }),
      limit: RECEIVE_WORK_DEFAULT_LIMIT,
    });
    const record = page.find(
      (item) => item.origin === 'caller' && item.messageId === messageId
    );
    if (record) {
      await completeCallerRecord(host, record.workId);
      return;
    }
    if (page.length < RECEIVE_WORK_DEFAULT_LIMIT) return;
    const last = page[page.length - 1]!;
    after = { arrivalSeq: last.arrivalSeq, workId: last.workId };
  }
}

/** List stored receives in arrival order, one page at a time. */
export async function listPendingCallerReceives(
  host: CallerReceiveHost,
  query: { ready?: boolean; after?: string; limit?: number } = {}
): Promise<{ items: PendingReceive[]; next?: string }> {
  const limit = query.limit ?? RECEIVE_WORK_DEFAULT_LIMIT;
  if (!Number.isSafeInteger(limit) || limit < 1) {
    throw new Error('listPendingReceives limit must be a positive integer');
  }
  let after: ReceiveWorkQuery['after'];
  if (query.after !== undefined) {
    // The `next` value is `<arrivalSeq>:<workId>`. An `arrivalSeq` is not
    // unique, so the cursor holds both values.
    const match = /^(\d+):([\s\S]+)$/.exec(query.after);
    const arrivalSeq = match ? Number(match[1]) : Number.NaN;
    if (!Number.isSafeInteger(arrivalSeq)) {
      throw new Error('listPendingReceives after must be the next value of an earlier page');
    }
    after = { arrivalSeq, workId: match![2]! };
  }
  const items: PendingReceive[] = [];
  for (;;) {
    const page = await host.storage.listReceiveWork({
      ...(query.ready === true && { stage: 'awaiting-completion' as const }),
      ...(after !== undefined && { after }),
      limit,
    });
    for (const record of page) {
      after = { arrivalSeq: record.arrivalSeq, workId: record.workId };
      if (record.stage === 'receipt-due') continue;
      items.push(pendingReceiveOf(host, record));
      if (items.length === limit) {
        return { items, next: `${record.arrivalSeq}:${record.workId}` };
      }
    }
    if (page.length < limit) return { items };
  }
}

/** Remove one stored receive that the application gives up on. */
export async function discardPendingCallerReceive(
  host: CallerReceiveHost,
  messageId: string
): Promise<PendingReceive | null> {
  let record: ReceiveWorkRecord | undefined;
  let after: ReceiveWorkQuery['after'];
  while (record === undefined) {
    const page = await host.storage.listReceiveWork({
      ...(after !== undefined && { after }),
      limit: RECEIVE_WORK_DEFAULT_LIMIT,
    });
    record = page.find(
      (item) => item.stage !== 'receipt-due' && item.messageId === messageId
    );
    if (record === undefined && page.length < RECEIVE_WORK_DEFAULT_LIMIT) return null;
    const last = page[page.length - 1];
    if (last !== undefined) after = { arrivalSeq: last.arrivalSeq, workId: last.workId };
  }
  // The delete checks the revision. A record that another path wrote is
  // read again once.
  for (let attempt = 0; ; attempt++) {
    if (await completeReceiveWork(host.ctx, record, 'expired')) {
      host.receiveQueue.forget(record.workId);
      // A later receive of the conversation can wait behind this one.
      host.receiveQueue.wake();
      return pendingReceiveOf(host, record);
    }
    if (attempt === 1) return null;
    const current = await host.storage.getReceiveWork(record.workId);
    if (current === null || current.stage === 'receipt-due') return null;
    record = current;
  }
}

/** Decrypt one envelope with no receive record. */
export async function decryptCallerEnvelope(
  host: CallerReceiveHost,
  envelope: IncomingEnvelope
): Promise<{ plaintext: string; groupContext?: GroupContentContext }> {
  if (envelope.messageType === 'retry_request') {
    throw new EncryptionError(
      'A retry_request envelope holds no plaintext; give it to receiveIncomingEnvelopes',
      EncryptionErrorCode.INVALID_CIPHERTEXT,
      { messageType: envelope.messageType, senderId: envelope.senderUserId }
    );
  }
  let commit: Awaited<ReturnType<SignalProtocolServiceCipher['commitEnvelope']>>;
  try {
    commit = await host.cipher.commitEnvelope(
      signalRelayEnvelopeOf(host.userId, host.deviceId, envelope),
      { sealedSender: host.sealedSender }
    );
  } catch (error) {
    if (error instanceof SealedRetryRequestReceived) {
      throw new EncryptionError(
        'A sealed retry_request envelope holds no plaintext; give it to receiveIncomingEnvelopes',
        EncryptionErrorCode.INVALID_CIPHERTEXT,
        { messageType: 'retry_request', senderId: error.envelope.senderUserId }
      );
    }
    throw error;
  }
  if (commit.kind === 'denied') throw commit.error;
  if (commit.kind !== 'committed') {
    throw new Error('A decrypt with no receive record committed one');
  }
  const { content } = commit;
  const claim = classifyGroupContent(
    content.messageType === 'sender_key' ? content.transportGroupId : null,
    content.inspected
  );
  let groupContext: GroupContentContext | undefined;
  if (claim) {
    const group = groupOfContext(claim);
    if ('denial' in group) throw new GroupReceiveRefusedError(group.denial);
    groupContext = group.context;
  }
  return {
    plaintext: host.contentAdapter.withoutGroupContext(content.plaintext),
    ...(groupContext !== undefined && { groupContext }),
  };
}

/** Receive one envelope that the application passed. */
export async function receiveForCaller(
  host: CallerReceiveHost,
  envelope: IncomingEnvelope,
  options: ProcessEnvelopeOptions | undefined
): Promise<{ outcome: ReceiveOutcome; error?: Error }> {
  if (envelope.messageType === 'retry_request') {
    throw new EncryptionError(
      'A retry_request envelope holds no plaintext; give it to receiveIncomingEnvelopes',
      EncryptionErrorCode.INVALID_CIPHERTEXT,
      { messageType: envelope.messageType, senderId: envelope.senderUserId }
    );
  }
  // The fingerprint covers the envelope as the Relay delivered it, before
  // any unseal, so every receive path stores one value for it.
  const workId = await deliveredEnvelopeFingerprint(host.userId, host.deviceId, envelope);
  const release = host.receiveQueue.hold(workId);
  try {
    // The record sorts after the stored records once the resume ends. The
    // wait comes before the retry family lock, which the resume also takes.
    await host.receiveQueue.seeded();
    return await receiveInRetryFamily(
      host.storage,
      host.logger,
      host.hooks,
      envelope,
      (family) => receiveForCallerLocked(host, envelope, family, workId, options)
    );
  } finally {
    release();
    host.receiveQueue.wake();
  }
}

/** Process multiple incoming encrypted message envelopes in SESAME convergence order. */
export async function processIncomingCallerEnvelopes(
  host: CallerReceiveHost,
  envelopes: IncomingEnvelope[],
  options?: ProcessEnvelopeOptions
): Promise<
  Array<
    | { envelope: IncomingEnvelope; outcome: ReceiveOutcome }
    | { envelope: IncomingEnvelope; error: Error }
  >
> {
  const sorted = sortEnvelopesForDecryption(envelopes);
  const results: Array<
    | { envelope: IncomingEnvelope; outcome: ReceiveOutcome }
    | { envelope: IncomingEnvelope; error: Error }
  > = [];

  for (const envelope of sorted) {
    try {
      const outcome = (await host.receiveForCaller(envelope, options)).outcome;
      results.push({ envelope, outcome });
    } catch (error) {
      results.push({ envelope, error: error as Error });
    }
  }

  return results;
}

/** Receive one envelope that the application passed, under its retry family lock. */
async function receiveForCallerLocked(
  host: CallerReceiveHost,
  envelope: IncomingEnvelope,
  family: RetryFamilyReceive,
  workId: string,
  options: ProcessEnvelopeOptions | undefined
): Promise<{ outcome: ReceiveOutcome; error?: Error }> {
  // The processed record of an envelope with no ID has no key.
  const receiveId = envelope.id ? workId : undefined;
  let record = await host.storage.getReceiveWork(workId);
  if (record) {
    // The application got the content. Only its receipt can wait.
    if (record.plaintext === undefined) {
      await host.markMessageDeliveredSilently(envelope.id, options);
      return { outcome: { kind: 'duplicate' } };
    }
    // The receive queue delivers a Relay record to onMessageDecrypted.
    if (isSignalProtocolRelayOrigin(record.origin)) {
      return {
        outcome: { kind: 'pending', messageId: record.messageId, reason: 'queued' },
      };
    }
    // A redelivery of content that waits for completeReceive.
    if (record.stage === 'awaiting-completion') {
      return { outcome: await processedReceive(host, record, options) };
    }
  } else {
    if (!(await family.admit(receiveId))) {
      await host.markMessageDeliveredSilently(envelope.id, options);
      return { outcome: { kind: 'duplicate' } };
    }
    const opened = await openForCaller(host, envelope, family, receiveId, options);
    const decrypted = await decryptForCaller(host, envelope, opened, family, workId, options);
    if ('outcome' in decrypted) return decrypted;
    record = decrypted.record;
  }

  // The record names the sender that its decrypt authenticated. A
  // redelivery of a committed record runs no seed, so it binds here.
  family.bindSender(record);
  const restored = await host.cipher.restoreCommitted(record);
  // The ratchet step is spent, so a resend cannot repair the content.
  if (restored.kind === 'denied') {
    await denyReceiveWork(host.ctx, record, restored, restored.error);
    await host.markMessageDeliveredSilently(envelope.id, options);
    return {
      outcome: { kind: 'denied', reason: receiveDenialReason(restored.error) },
      error: restored.error,
    };
  }
  const { content } = restored;
  // A null message carries no content, so the caller never gets it.
  if (content.inspected.nullMessage) {
    await family.consumeNull(receiveId);
    await completeReceiveWork(host.ctx, record);
    await host.markMessageDeliveredSilently(envelope.id, options);
    return { outcome: { kind: 'null-message' } };
  }
  // Outcome 1 comes before the return. A redelivery after a failed write
  // finds the committed record and writes it again, as on the Relay path.
  await family.fulfill({
    senderKeyDistribution: content.inspected.senderKeyDistribution !== undefined,
    content:
      content.inspected.senderKeyDistribution === undefined ||
      content.inspected.senderKeyDistributionOnly === false,
    ...SignalProtocolRelaySubscriptionOps.groupOfFulfill(content),
  });
  // A GroupKeySync from an own device is SDK content, so the caller
  // never gets it.
  if (await host.cipher.consumeGroupKeySync(content)) {
    await completeReceiveWork(host.ctx, record);
    await host.markMessageDeliveredSilently(envelope.id, options);
    return { outcome: { kind: 'null-message' } };
  }
  // A first sync is SDK content too. A callback that throws leaves the
  // record open, so the content arrives again.
  if (await host.cipher.consumeFirstSync(content)) {
    await completeReceiveWork(host.ctx, record);
    await host.markMessageDeliveredSilently(envelope.id, options);
    return { outcome: { kind: 'null-message' } };
  }
  // A verification state sync from an own device updates the trust state
  // of its target. The application still gets the content.
  await host.cipher.applyVerificationStateSync(content);
  const decision = await host.cipher.decideGroupContent(content);
  if (decision.kind === 'denied') {
    await denyReceiveWork(host.ctx, record, content, decision.error);
    await host.markMessageDeliveredSilently(envelope.id, options);
    return { outcome: { kind: 'denied', reason: decision.error.reason }, error: decision.error };
  }
  const expiresAt = receiveExpiresAt(record);
  if (decision.kind === 'unavailable') {
    await blockReceiveWork(host.ctx, record, content, decision, Date.now(), expiresAt);
    return {
      outcome: { kind: 'pending', messageId: content.messageId, reason: decision.error.reason },
      error: decision.error,
    };
  }
  const awaiting =
    (await awaitReceiveCompletion(host.ctx, record, decision.groupId, expiresAt)) ??
    (await host.storage.getReceiveWork(workId)) ??
    record;
  return { outcome: await processedReceive(host, awaiting, options) };
}

/** Open the seal of a sealed envelope that the application passed. */
async function openForCaller(
  host: CallerReceiveHost,
  envelope: IncomingEnvelope,
  family: RetryFamilyReceive,
  receiveId: string | undefined,
  options: ProcessEnvelopeOptions | undefined
): Promise<{ inner: IncomingEnvelope; arrivedSealed: boolean }> {
  if (envelope.messageType !== 'unidentified_sender' || !host.sealedSender) {
    return { inner: envelope, arrivedSealed: false };
  }
  const identityKeyPair = await host.storage.getIdentityKey();
  if (!identityKeyPair) {
    throw new EncryptionError(
      'No identity key pair for sealed sender decryption',
      EncryptionErrorCode.DECRYPTION_FAILED
    );
  }
  let unsealed: Awaited<ReturnType<typeof unsealMessage>>;
  try {
    unsealed = await unsealMessage(
      envelope.ciphertext,
      base64ToBytes(identityKeyPair.dhKey.privateKey),
      host.userId,
      host.deviceId,
      host.sealedSender,
      envelope.serverTimestamp,
      host.logger
    );
  } catch (error) {
    if (family.member !== undefined) {
      await host.sendRetryRequestInternal(
        family.withRequestedSender(envelope),
        error as Error,
        family,
        receiveId,
        options
      );
    }
    throw error;
  }
  // A sealed retry request holds no plaintext, as an identified one.
  // It asks for no resend of itself.
  if (unsealed.contentType === SealedSenderContentType.PLAINTEXT_CONTENT) {
    throw new EncryptionError(
      'A sealed retry_request envelope holds no plaintext; give it to receiveIncomingEnvelopes',
      EncryptionErrorCode.INVALID_CIPHERTEXT,
      { messageType: 'retry_request', senderId: unsealed.senderUserId }
    );
  }
  return {
    inner: {
      ...envelope,
      senderUserId: unsealed.senderUserId,
      senderDeviceId: unsealed.senderDeviceId,
      ciphertext: unsealed.innerCiphertextBase64,
      messageType: envelopeTypeForContent(unsealed.contentType),
      contentHint: unsealed.contentHint,
    },
    arrivedSealed: true,
  };
}

/** Decrypt one opened envelope under the receive admission, and commit its receive record. */
async function decryptForCaller(
  host: CallerReceiveHost,
  envelope: IncomingEnvelope,
  opened: { inner: IncomingEnvelope; arrivedSealed: boolean },
  family: RetryFamilyReceive,
  workId: string,
  options: ProcessEnvelopeOptions | undefined
): Promise<{ record: ReceiveWorkRecord } | { outcome: ReceiveOutcome; error?: Error }> {
  const { inner, arrivedSealed } = opened;
  const receiveId = envelope.id ? workId : undefined;
  const handle = createReceiveCommit({
    storage: host.storage,
    policy: host.receiveQueue.policy,
    logger: host.logger,
    contentAdapter: host.contentAdapter,
    family,
    workId,
    origin: 'caller',
    receiptJoin: false,
  });
  const failure = { reported: false };
  let admitted: { value: string } | null;
  try {
    const seed = handle.commit.seed(
      signalRelayEnvelopeOf(host.userId, host.deviceId, inner),
      arrivedSealed
    );
    if (inner.messageType === 'sender_key') {
      const framed = envelopeCiphertextBytes(inner.ciphertext);
      const groupId = await host.senderKeyManager.resolveGroupForFramedMessage(
        framed,
        inner.senderUserId,
        inner.senderDeviceId
      );
      if (groupId === null) {
        throw new EncryptionError(
          `No sender key from ${inner.senderUserId} matches this group message - request key distribution`,
          EncryptionErrorCode.SESSION_NOT_FOUND
        );
      }
      admitted = await host.groupSenderKeys.run(groupId, (rawGroupId) =>
        handle.commit.admit(rawGroupId, () =>
          GroupOps.decryptGroupMessage(
            host.ctx,
            host.senderKeyManager,
            rawGroupId,
            inner.senderUserId,
            inner.senderDeviceId,
            framed,
            seed
          )
        )
      );
    } else {
      const ciphertext = utf8Decode(envelopeCiphertextBytes(inner.ciphertext)) as Ciphertext;
      const address = ProtocolAddress.create(inner.senderUserId, inner.senderDeviceId);
      admitted = await handle.commit.admit(null, async () => {
        try {
          return await MessageOps.decryptMessage(host.ctx, address, ciphertext, seed);
        } catch (error) {
          failure.reported = true;
          throw error;
        }
      });
    }
  } catch (error) {
    if (handle.seeded() && !isPartialCommitKyberPreKeyUse(error as Error)) throw error;
    if (receiveRefusal(error) !== null) {
      await reportReceiveRefusal(
        host.storage,
        host.hooks,
        inner,
        error as Error,
        receiveId,
        failure.reported
      );
      await host.markMessageDeliveredSilently(envelope.id, options);
      return {
        outcome: { kind: 'denied', reason: receiveDenialReason(error as Error) },
        error: error as Error,
      };
    }
    if (isRetryableDecryptionError(error as Error)) {
      await host.sendRetryRequestInternal(inner, error as Error, family, receiveId, options);
    }
    throw error;
  }
  if (admitted === null) {
    return { outcome: { kind: 'refused', persisted: false, reason: 'capacity' } };
  }
  const record = await host.storage.getReceiveWork(workId);
  if (!record) throw new Error('The store did not commit the receive record');
  return { record };
}

/** The `processed` outcome of a helper record that waits for completion. */
async function processedReceive(
  host: CallerReceiveHost,
  record: ReceiveWorkRecord,
  options: ProcessEnvelopeOptions | undefined
): Promise<ProcessedReceive> {
  const outcome: ProcessedReceive = {
    kind: 'processed',
    plaintext: host.contentAdapter.withoutGroupContext(record.plaintext!),
    messageId: record.messageId,
    ...(record.groupId !== undefined && { groupId: extractGroupId(record.groupId) }),
  };
  if (options?.onPersist) {
    try {
      await options.onPersist(outcome);
    } catch (error) {
      host.logger.warn('The application failed to store received content', {
        category: 'E2EE',
        data: {
          messageId: outcome.messageId,
          behavior: 'RECEIVE_PERSIST_FAILED',
          error: (error as Error).message,
        },
      });
      return outcome;
    }
    await completeCallerRecord(host, record.workId);
  }
  return outcome;
}

/** Complete one helper record that waits for completion. */
async function completeCallerRecord(host: CallerReceiveHost, workId: string): Promise<void> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const record = await host.storage.getReceiveWork(workId);
    if (record?.origin !== 'caller' || record.stage !== 'awaiting-completion') return;
    if (await completeReceiveWork(host.ctx, record)) return;
  }
}

/** The application view of one stored receive. */
function pendingReceiveOf(host: CallerReceiveHost, record: ReceiveWorkRecord): PendingReceive {
  const ready = record.stage === 'awaiting-completion';
  return {
    messageId: record.messageId,
    stage: ready ? 'awaiting-completion' : 'decrypted',
    origin: reportedReceiveWorkOrigin(record.origin),
    receivedAt: record.receivedAt,
    senderId: record.senderUserId,
    senderDeviceId: record.senderDeviceId,
    ...(record.groupId !== undefined && { groupId: extractGroupId(record.groupId) }),
    ...(ready &&
      record.plaintext !== undefined && {
        plaintext: host.contentAdapter.withoutGroupContext(record.plaintext),
      }),
    hookAttempts: record.hookAttempts ?? 0,
  };
}
