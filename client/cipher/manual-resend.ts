/**
 * SignalProtocolServiceCipher collaborator: manual-resend.
 *
 * Extracted from client/signal-service-cipher.ts.
 */

import type { ServiceCipherHost } from './cipher-host';
import type {
  SealedSenderAuth,
} from '../../remote/signal-relay/types';
import {
  EncryptionError,
  EncryptionErrorCode,
} from '../../types';
import type {
  SendResult,
} from '../contracts/types';
import {
  ContentHint,
} from '../../types/messages';
import * as CryptoUtils from '../../internal/crypto';
import { endOutgoingMessageIntent, getOutgoingMessageIntent, outgoingDestinationProgressKey, getRetryResend, retryRequestAttempt, storeRetryResend, withOutgoingMessageIntentLock, addOutgoingManualResend, endOutgoingManualResend, isOpenManualResend, OUTGOING_POSTING_WINDOW_MS, outgoingManualResends, recordOutgoingManualResendProgress, type RetryResendTarget, type StoredDestinationProgress, type StoredManualResend, type StoredOutgoingMessageIntent, type StoredRetryResend } from '../../local/store/reliability';

import { acquireUntilStopped } from '../signal-relay-wire/signal-relay-work';

import {
  signalRelayHoldsMessageId,
  signalRelayOperationRefusal,
  type SignalProtocolRelayPostAcceptance,
} from '../signal-relay-wire/signal-relay-acceptance';
import {
  attachSendDeadline,
  provenRefused,
  manualResendIntent,
  SendCallEvidence,
  type ManualResendEndReport,
  storedAcceptance,
  storedSendEndError,
} from '../send/send-deadline';
import {
  type IntentContent,
} from '../send/send-intent-driver';
import {
  type DeviceSetUnresolved,
} from '../send/device-set-reconciliation';
import {
  recipientSendEnd,
  recipientDestinations,
  manualResendOrderKey,
  endedManualResendIntent,
  planManualResend,
  manualResendDestinations,
  manualResendResult,
  attachClientMessageId,
  isConclusiveDeviceRejection,
  retryResendAttemptId,
  type ManualResendPlan,
  type DevicePostControl,
  type EncryptedResend,
  type ResendOptions,
} from './cipher-contracts';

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
export async function resendToDevice(
host: ServiceCipherHost,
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
  if (!host.signalProtocolRelay) throw new Error('Relay not configured - cannot resend');
  const { retry } = options;
  if (content === null && retry === undefined) {
    throw new Error('A resend without content needs a stored attempt');
  }
  // The answer carries the attempt number of its request.
  const target = retry && { ...retry, attempt: retryRequestAttempt(retry) };
  const handoffGroupId = options.senderKeyHandoff?.groupId;
  const post = async (resend: StoredRetryResend): Promise<void> => {
    try {
      await postResend(host, resend, retryResendAttemptId(resend), stopSignal);
    } catch (error) {
      if (!signalRelayHoldsMessageId(error)) throw error;
      // Only this sender posts this ID, and it posts one encryption under
      // each attempt ID. A new seal with a new sender certificate changes
      // only the outer layer. So a conflict means that the Relay holds that
      // encryption from an earlier post.
      host.logger.info('The Relay holds an earlier encryption of a retry resend attempt', {
        category: 'E2EE',
        data: { retryId: resend.retryId, kind: resend.kind, attempt: resend.attempt },
      });
      return;
    }
    if (handoffGroupId !== undefined) {
      await host.recordSenderKeyHandoff(handoffGroupId, resend.message);
    }
  };
  return await acquireUntilStopped(
    host.lock,
    `encrypt:${recipientUserId}`,
    async () => {
      if (target === undefined) {
        const resend = await host.encryptResend(recipientUserId,
          recipientDeviceId,
          content!,
          options
        );
        await postResend(host, resend, await CryptoUtils.generateUuidV4(), stopSignal);
        if (handoffGroupId !== undefined) {
          await host.recordSenderKeyHandoff(handoffGroupId, resend.message);
        }
        return true;
      }
      const stored = await getRetryResend(
        host.storage,
        recipientUserId,
        recipientDeviceId,
        target.failedEnvelopeId
      );
      // A terminal record holds no resend to post again.
      if (
        stored !== null &&
        stored.terminal === undefined &&
        stored.requestEnvelopeId === target.requestEnvelopeId &&
        stored.kind === target.kind
      ) {
        // The acceptance of the stored attempt is unknown, so nothing
        // more posts under its ID.
        if (stored.acceptanceUnknown === true) {
          host.logger.info('A stored retry resend has unknown acceptance, so nothing posts', {
            category: 'E2EE',
            data: { retryId: stored.retryId, kind: stored.kind, attempt: stored.attempt },
          });
          return content !== null;
        }
        try {
          await post(stored);
          return true;
        } catch (error) {
          if (signalRelayOperationRefusal(error) !== 'OPERATION_EXPIRED') throw error;
        }
        // The Relay no longer admits or replays the stored operation. It
        // can have accepted an earlier post of these bytes, so the
        // attempt keeps its ID and gets no new encryption.
        await storeRetryResend(host.storage, { ...stored, acceptanceUnknown: true });
        host.logger.info('A stored retry resend expired, and its acceptance is unknown', {
          category: 'E2EE',
          data: { retryId: stored.retryId, kind: stored.kind, attempt: stored.attempt },
        });
        return content !== null;
      }
      if (content === null) return false;
      // Only a target with no matching record gets here: a new request
      // attempt or another kind, so a new ID. Its one encryption replaces
      // the record before its post.
      const resend: StoredRetryResend = {
        ...target,
        ...(await host.encryptResend(recipientUserId, recipientDeviceId, content, options)),
      };
      await storeRetryResend(host.storage, resend);
      await post(resend);
      return true;
    },
    stopSignal
  );
}

/**
 * Post the encrypted bytes of a resend with their operation epoch, under
 * one client message ID. `control` gives the request checks of the post.
 */
async function postResend(
host: ServiceCipherHost,
resend: EncryptedResend,
  clientMessageId: string,
  stopSignal?: AbortSignal,
  control: Pick<DevicePostControl, 'beforeRequest' | 'onRequest'> = {}
): Promise<SignalProtocolRelayPostAcceptance> {
  const { message } = resend;
  if (
    resend.transportMode !== 'identified' &&
    (!message.sealedSenderMessage || !resend.sealedSenderAuth)
  ) {
    throw new Error('Corrupt retry-resend record');
  }
  const required = resend.transportMode === 'sealed_sender_required';
  const auth = await resolveResendAuthorization(host, resend);
  if (auth === null && required) {
    throw new EncryptionError(
      'Required group sealed-sender authorization is unavailable',
      EncryptionErrorCode.SEALED_SENDER_REQUIRED,
      { recipientUserId: message.recipientUserId }
    );
  }
  return host.sendToDevice(
    message,
    message.ciphertext,
    message.messageType,
    message.recipientRegistrationId,
    null,
    resend.contentHint,
    clientMessageId,
    auth === null
      ? undefined
      : {
          sentMessageBase64: message.sealedSenderMessage!,
          auth,
          deliveryMode: required ? 'required' : 'preferred',
          certificateExpiresAt: message.sealedSenderCertificateExpiresAt,
          sealHint: resend.contentHint,
        },
    {
      ...(stopSignal && { stopSignal }),
      operationEpochMilliseconds: resend.operationEpochMilliseconds,
      ...(control.beforeRequest && { beforeRequest: control.beforeRequest }),
      ...(control.onRequest && { onRequest: control.onRequest }),
    }
  );
}

/**
 * The sealed authorization of one resend post, or null when the post goes
 * identified. A stored group endorsement resolves again for the device's
 * account, and resolves to null when the group has none for it.
 */
async function resolveResendAuthorization(
host: ServiceCipherHost,
resend: EncryptedResend
): Promise<SealedSenderAuth | null> {
  const stored = resend.transportMode === 'identified' ? undefined : resend.sealedSenderAuth;
  if (stored === undefined) return null;
  if (stored.type === 'accessKey') return { ...stored };
  return host.resolveGroupSendAuthorization(stored.groupId, [resend.message.recipientUserId]);
}

/**
 * Encrypt one attempt of a resend, with the epoch of the options or the
 * current time as its operation epoch. The resend of a group send's
 * message takes the sealed authorization of a pre-message: the
 * recipient's access key first, then the group endorsement of the
 * recipient's account.
 */
export async function encryptResend(
host: ServiceCipherHost,
recipientUserId: string,
  recipientDeviceId: number,
  content: string | Uint8Array,
  options: ResendOptions
): Promise<EncryptedResend> {
  const operationEpochMilliseconds = options.operationEpochMilliseconds ?? Date.now();
  const groupId = await host.findSentGroupId(recipientUserId, options.timestamp);
  const sealedSender =
    groupId === undefined
      ? await host.resolveSealedSenderContext(recipientUserId)
      : await host.resolveDistributionSealedSender(recipientUserId, groupId);
  const directSealedSender =
    sealedSender && host.signalProtocolRelay?.sendMultiRecipientUnidentified ? sealedSender : null;
  let sealedSenderAuth: EncryptedResend['sealedSenderAuth'];
  if (directSealedSender?.auth.type === 'accessKey') {
    sealedSenderAuth = { ...directSealedSender.auth };
  } else if (directSealedSender && groupId !== undefined) {
    sealedSenderAuth = { type: 'groupSendToken', groupId };
  } else if (directSealedSender) {
    // Only a group send resolves an endorsement.
    throw new Error('Direct sealed-sender delivery requires access-key authorization');
  }
  const message = await host.sesameManager.sendMessage(
    recipientUserId,
    recipientDeviceId,
    typeof content === 'string' ? new TextEncoder().encode(content) : content,
    { clientTimestamp: options.timestamp, includeSyncMessages: false }
  );
  return {
    operationEpochMilliseconds,
    transportMode: directSealedSender
      ? directSealedSender.config.deliveryMode === 'required'
        ? 'sealed_sender_required'
        : 'sealed_sender_preferred'
      : 'identified',
    ...(sealedSenderAuth && { sealedSenderAuth }),
    ...(options.contentHint !== undefined && { contentHint: options.contentHint }),
    message: {
      ...(await host.prepareStoredDirectDeviceMessage(
        message,
        directSealedSender,
        options.contentHint
      )),
      ...(options.senderKeyHandoff && {
        senderKeyHandoff: {
          senderKeyId: options.senderKeyHandoff.senderKeyId,
          generation: options.senderKeyHandoff.generation,
        },
      }),
    },
  };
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
export async function resendOutgoingMessage(
host: ServiceCipherHost,
clientMessageId: string,
  content: IntentContent | undefined,
  options: { stopSignal?: AbortSignal; report?: ManualResendEndReport } = {}
): Promise<SendResult> {
  const { stopSignal, report } = options;
  try {
    return await withManualResendOrderLock(host, clientMessageId, stopSignal, () =>
      resendOutgoingMessageOrdered(host, clientMessageId, content, stopSignal, report)
    );
  } catch (error) {
    throw attachClientMessageId(error, clientMessageId);
  }
}

/**
 * Post the open manual resend of an ended intent again for the SDK send
 * driver, as `resendOutgoingMessage` does with no content. When the intent
 * has no open resend under the intent lock, for example because a
 * `resendMessage` call ended it after the driver listed it, the call posts
 * nothing and fills nothing in `report`.
 */
export async function replayManualResend(
host: ServiceCipherHost,
clientMessageId: string,
  options: { stopSignal?: AbortSignal; report: ManualResendEndReport }
): Promise<void> {
  const { stopSignal, report } = options;
  try {
    await withManualResendOrderLock(host, clientMessageId, stopSignal, () =>
      withOutgoingMessageIntentLock(host.storage, clientMessageId, async () => {
        const intent = await getOutgoingMessageIntent(host.storage, clientMessageId);
        const open = intent && outgoingManualResends(intent).find(isOpenManualResend);
        if (!intent || !open) return;
        await continueManualResend(host, endedManualResendIntent(intent), open, stopSignal, report);
      })
    );
  } catch (error) {
    throw attachClientMessageId(error, clientMessageId);
  }
}

/**
 * Run `operation` under the order lock of the recipient of a stored send.
 * A resend keeps the order of the sends to its recipient, as a send does,
 * and the lock serializes the manual resends of one intent.
 */
async function withManualResendOrderLock<T>(
host: ServiceCipherHost,
clientMessageId: string,
  stopSignal: AbortSignal | undefined,
  operation: () => Promise<T>
): Promise<T> {
  if (!host.signalProtocolRelay) throw new Error('Relay not configured - cannot resend');
  const stored = await getOutgoingMessageIntent(host.storage, clientMessageId);
  if (!stored) throw new Error('No stored send has this clientMessageId');
  return acquireUntilStopped(
    host.lock,
    `encrypt:${manualResendOrderKey(stored)}`,
    operation,
    stopSignal
  );
}

/**
 * Post a manual resend under the order lock. No encrypt lock is taken
 * while the intent lock is held: a send takes its encrypt lock before the
 * intent lock, so the other order can deadlock with it.
 *
 * 1. Under the intent lock, an open resend posts or ends. With no open
 *    resend, the checks run and the call plans a new resend.
 * 2. With no intent lock held, the call encrypts the content for each
 *    target device.
 * 3. Under the intent lock, the call stores the resend, which refuses a
 *    change to the intent since step 1, and posts it.
 */
async function resendOutgoingMessageOrdered(
host: ServiceCipherHost,
clientMessageId: string,
  content: IntentContent | undefined,
  stopSignal: AbortSignal | undefined,
  report: ManualResendEndReport | undefined
): Promise<SendResult> {
  const step = await withOutgoingMessageIntentLock(
    host.storage,
    clientMessageId,
    async (): Promise<{ done: SendResult } | { plan: ManualResendPlan }> => {
      const intent = endedManualResendIntent(
        await getOutgoingMessageIntent(host.storage, clientMessageId)
      );
      const open = outgoingManualResends(intent).find(isOpenManualResend);
      if (open) return { done: await continueManualResend(host, intent, open, stopSignal, report) };
      return {
        plan: await planManualResend(intent, content, host.userId, host.deviceId, (plaintext) =>
          host.withoutGroupContext(plaintext)
        ),
      };
    }
  );
  if ('done' in step) return step.done;
  const resend = await encryptManualResend(host, step.plan, stopSignal);
  return withOutgoingMessageIntentLock(host.storage, clientMessageId, async () => {
    const intent = await addOutgoingManualResend(host.storage, clientMessageId, resend);
    return continueManualResend(host, intent, resend, stopSignal, report);
  });
}

/**
 * Post an open manual resend, or end it from its stored progress at or
 * after its deadline. The caller holds the intent lock.
 */
async function continueManualResend(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  resend: StoredManualResend,
  stopSignal: AbortSignal | undefined,
  report: ManualResendEndReport | undefined
): Promise<SendResult> {
  if (Date.now() >= resend.deadlineAt) {
    const ended = await endStoredManualResend(host, intent, resend);
    if (report) report.ended = { intent, resend: ended };
    if (ended.result) return { ...ended.result, clientTimestamp: intent.clientTimestamp };
    throw storedSendEndError(manualResendIntent(intent, ended));
  }
  return postManualResend(host, intent, resend, stopSignal, report);
}

/**
 * Encrypt a planned manual resend for each of its target devices. The
 * caller holds the order lock of the recipient and no intent lock.
 */
async function encryptManualResend(
host: ServiceCipherHost,
plan: ManualResendPlan,
  stopSignal: AbortSignal | undefined
): Promise<StoredManualResend> {
  const { intent, targets, manualMessageId, createdAt } = plan;
  // A group resend is a direct message to each device, with the group
  // context of the content that the group send carried. The logged bytes
  // of the group send carry that context already. The caller bytes of a
  // message record take the current context once.
  const bytes =
    intent.kind === 'group' && !plan.content.withGroupContext
      ? await host.contentWithGroupContext(intent.recipientId, plan.content.content)
      : plan.content.content;
  const messages: StoredManualResend['messages'] = [];
  const heldOrderKey = manualResendOrderKey(intent);
  for (const device of targets) {
    const encrypt = () =>
      host.encryptResend(device.userId, device.deviceId, bytes, {
        timestamp: intent.clientTimestamp,
        ...(intent.contentHint !== undefined && { contentHint: intent.contentHint }),
        operationEpochMilliseconds: createdAt,
      });
    // encryptResend takes no lock. As in the retry resend, the encryption
    // to a user runs under the order lock of that user. The caller holds
    // that lock for the recipient of a direct send, and the lock is not
    // reentrant.
    const encrypted =
      device.userId === heldOrderKey
        ? await encrypt()
        : await acquireUntilStopped(host.lock, `encrypt:${device.userId}`, encrypt, stopSignal);
    messages.push({
      transportMode: encrypted.transportMode,
      ...(encrypted.sealedSenderAuth && { sealedSenderAuth: encrypted.sealedSenderAuth }),
      ...(encrypted.contentHint !== undefined && { contentHint: encrypted.contentHint }),
      message: { ...encrypted.message, clientMessageId: manualMessageId },
    });
  }
  return {
    manualMessageId,
    createdAt,
    operationEpochMilliseconds: createdAt,
    deadlineAt: createdAt + OUTGOING_POSTING_WINDOW_MS,
    messages,
  };
}

/** The evidence of one call of a manual resend, from its stored progress. */
function manualResendEvidence(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  resend: StoredManualResend
): SendCallEvidence {
  return new SendCallEvidence({
    clientMessageId: intent.clientMessageId,
    deadlineAt: resend.deadlineAt,
    ...(resend.destinationProgress && { progress: resend.destinationProgress }),
    progressFromStart: true,
    ...(intent.transportMode === 'sealed_sender_required' && { sealedSenderRequired: true }),
    clock: () => Date.now(),
    refusesDevice: isConclusiveDeviceRejection,
    recordProgress: (key, update) =>
      recordOutgoingManualResendProgress(
        host.storage,
        intent.clientMessageId,
        resend.manualMessageId,
        key,
        update
      ),
  });
}

/**
 * Post each device of an open manual resend under its stored epoch, and
 * end the resend when each device is accepted or when it is due. The
 * caller holds the intent lock.
 */
async function postManualResend(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  resend: StoredManualResend,
  stopSignal: AbortSignal | undefined,
  report: ManualResendEndReport | undefined
): Promise<SendResult> {
  const { clientMessageId } = intent;
  const { manualMessageId } = resend;
  const evidence = manualResendEvidence(host, intent, resend);
  const destinations = manualResendDestinations(resend);
  let skippedRefusal = false;
  let acceptances: SignalProtocolRelayPostAcceptance[];
  try {
    const posted = await host.sendPhase(
      resend.messages.map((stored, index) => ({
        recipientUserId: stored.message.recipientUserId,
        recipientDeviceId: stored.message.recipientDeviceId,
        stored,
        destination: destinations[index]!,
      })),
      async ({ stored, destination }): Promise<SignalProtocolRelayPostAcceptance | undefined> => {
        const { device, postMessageId } = destination;
        const key = outgoingDestinationProgressKey(postMessageId, device);
        if (provenRefused(resend.destinationProgress?.[key])) {
          skippedRefusal = true;
          return undefined;
        }
        return evidence.post(destination, (onRequest) =>
          postResend(host, 
            { ...stored, operationEpochMilliseconds: resend.operationEpochMilliseconds },
            manualMessageId,
            stopSignal,
            {
              beforeRequest: async () => {
                await evidence.check();
                await recordOutgoingManualResendProgress(
                  host.storage,
                  clientMessageId,
                  manualMessageId,
                  key,
                  {
                    phase: 'recipient',
                    userId: device.userId,
                    deviceId: device.deviceId,
                    postMessageId,
                    request: true,
                  }
                );
              },
              onRequest,
            }
          )
        );
      },
      'device',
      stopSignal
    );
    acceptances = posted.filter((acceptance) => acceptance !== undefined);
  } catch (error) {
    const end = await endDueManualResend(host, intent, resend, evidence, report);
    if (end) throw end;
    throw attachSendDeadline(error, resend.deadlineAt);
  }
  if (skippedRefusal) {
    const end = await endDueManualResend(host, intent, resend, evidence, report);
    if (end) throw end;
  }
  const result = manualResendResult(intent, resend, acceptances);
  const ended = await endOutgoingManualResend(
    host.storage,
    clientMessageId,
    manualMessageId,
    { result }
  );
  if (ended && report) report.ended = { intent, resend: ended };
  return { ...result, clientTimestamp: intent.clientTimestamp };
}

/**
 * End a manual resend that is due after a failed post (contract §3.4), and
 * return the error of its end. Undefined when the resend stays open. The
 * caller holds the intent lock.
 */
async function endDueManualResend(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  resend: StoredManualResend,
  evidence: SendCallEvidence,
  report: ManualResendEndReport | undefined
): Promise<Error | undefined> {
  const current =
    (await getOutgoingMessageIntent(host.storage, intent.clientMessageId))?.manualResends?.find(
      (candidate) => candidate.manualMessageId === resend.manualMessageId
    ) ?? resend;
  const end = evidence.end(manualResendDestinations(resend), current.destinationProgress);
  if (!end) return undefined;
  const ended = await endOutgoingManualResend(
    host.storage,
    intent.clientMessageId,
    resend.manualMessageId,
    { outcome: end.outcome, destinationProgress: end.destinationProgress }
  );
  if (ended && report) report.ended = { intent, resend: ended };
  return end.error;
}

/**
 * End an open manual resend from its stored progress, and post nothing:
 * with its result when the Relay accepted each of its devices, else with
 * its class. The caller holds the intent lock.
 */
async function endStoredManualResend(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  resend: StoredManualResend
): Promise<StoredManualResend> {
  const destinations = manualResendDestinations(resend);
  const progress = resend.destinationProgress ?? {};
  const end = manualResendEvidence(host, intent, resend).classify(destinations, progress);
  const clock = () => Date.now();
  const ended = await endOutgoingManualResend(
    host.storage,
    intent.clientMessageId,
    resend.manualMessageId,
    end
      ? { outcome: end.outcome, destinationProgress: end.destinationProgress }
      : {
          result: manualResendResult(
            intent,
            resend,
            destinations.map(({ device, postMessageId }) =>
              storedAcceptance(progress[outgoingDestinationProgressKey(postMessageId, device)]!, clock)
            )
          ),
        }
  );
  if (!ended) throw new Error('A manual resend ended in another call');
  return ended;
}

/**
 * End an open manual resend whose posting deadline has passed, from its
 * stored progress, and post nothing. The SDK send driver calls it. Under
 * the intent lock, the call reads the intent again.
 *
 * @returns The intent and the ended resend, or undefined when the resend
 *   is gone, ended or not yet due
 */
export async function endPastDeadlineManualResend(
host: ServiceCipherHost,
clientMessageId: string,
  manualMessageId: string
): Promise<{ intent: StoredOutgoingMessageIntent; resend: StoredManualResend } | undefined> {
  return withOutgoingMessageIntentLock(host.storage, clientMessageId, async () => {
    const intent = await getOutgoingMessageIntent(host.storage, clientMessageId);
    const resend = intent?.manualResends?.find(
      (candidate) => candidate.manualMessageId === manualMessageId
    );
    if (!intent || !resend || !isOpenManualResend(resend)) return undefined;
    if (Date.now() < resend.deadlineAt) return undefined;
    return { intent, resend: await endStoredManualResend(host, intent, resend) };
  });
}

/**
 * End a replay whose recipient phase posted no device that a stored
 * refusal proves refused (`provenRefused`). When every open device has such
 * a refusal, the send ends now: the outbox stores its outcome, and the end
 * error is thrown. Otherwise the call returns, and the replay goes on.
 */
export async function endRefusedReplay(
host: ServiceCipherHost,
intent: StoredOutgoingMessageIntent,
  evidence: SendCallEvidence
): Promise<void> {
  const current =
    (await getOutgoingMessageIntent(host.storage, intent.clientMessageId)) ?? intent;
  const end = recipientSendEnd(current, evidence, host.userId, host.deviceId);
  if (!end) return;
  await endOutgoingMessageIntent(host.storage, intent.clientMessageId, {
    outcome: end.outcome,
    destinationProgress: end.destinationProgress,
  });
  throw end.error;
}

/**
 * The end of a recipient phase that the device-set reconciliation ended
 * unresolved: the class of the send at this point (contract §3.4), from
 * the evidence of the call and the stored progress. Reason `expired` gives
 * `acceptance-unknown`, because the Relay refused the restart post with
 * OPERATION_EXPIRED and an earlier post of the operation can have been
 * accepted. Undefined for an intent that is gone or ended, or whose
 * recipient destinations are all accepted. The caller holds the intent
 * lock.
 */
export async function unresolvedRecipientEnd(
host: ServiceCipherHost,
clientMessageId: string,
  evidence: SendCallEvidence,
  unresolved: DeviceSetUnresolved
): Promise<
  { outcome: NonNullable<StoredOutgoingMessageIntent['outcome']>; destinationProgress: Record<string, StoredDestinationProgress> } | undefined
> {
  const current = await getOutgoingMessageIntent(host.storage, clientMessageId);
  if (!current || current.result || current.outcome !== undefined) return undefined;
  const end = evidence.classify(
    recipientDestinations(current, host.userId, host.deviceId),
    current.destinationProgress
  );
  if (!end) return undefined;
  return {
    outcome: unresolved.reason === 'expired' ? 'acceptance-unknown' : end.outcome,
    destinationProgress: end.destinationProgress,
  };
}
