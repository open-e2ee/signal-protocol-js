/**
 * Incoming envelope decryption, unsealing, commit, restore, and group content
 * decision operations for SignalProtocolServiceCipher.
 *
 * Extracted from client/signal-service-cipher.ts so incoming receive routing
 * and content verification have one cohesive owner.
 */

import type { KeyedLock } from '../../internal/concurrency/keyed-lock';
import * as CryptoUtils from '../../internal/crypto';
import { base64ToBytes } from '../../internal/crypto';
import { extractGroupId } from '../../internal/groups';
import type { SenderKeyManager } from '../../internal/protocol/sender-keys';
import type { SesameManager, SesameMessage } from '../../internal/sesame/types';
import { isSignalProtocolRelayOrigin } from '../../local/store/receive-work';
import type { Logger } from '../../logger';
import type { Envelope } from '../../remote/signal-relay/types';
import { recordServerClockSample } from '../../internal/server-clock';
import {
  EncryptionError,
  EncryptionErrorCode,
  type ReceiveWorkRecord,
  type ReceiveWorkSeed,
  type SignalProtocolLocalStore,
} from '../../types';
import { ProtocolAddress } from '../../types/address';
import type { SealedSenderConfig } from '../config';
import type { InspectedSignalProtocolContent, SignalProtocolContentAdapter } from '../contracts/content-adapter';
import { envelopeCiphertextBytes } from '../receive/delivery-error';
import type { DecryptedEnvelope } from '../contracts/event-hooks';
import {
  classifyGroupContent,
  groupOfContext,
  GroupReceiveRefusedError,
  GroupReceiveUnavailableError,
  refuseSyncFromOtherAccount,
  type GroupReceiveEvaluator,
} from '../groups/group-receive-authorization';
import type { GroupSenderKeyOperations } from '../groups/group-sender-key-operations';
import { attachFailedGroup } from '../retry/retry-terminal-recovery';
import {
  attachUnsealedEnvelope,
  reconstructEnvelope,
  SealedRetryRequestReceived,
  unsealMessage,
} from './sealed-sender';
import { acquireUntilStopped } from '../signal-relay-wire/signal-relay-work';
import type {
  CommittedContent,
  EnvelopeCommit,
  EnvelopeCommitOptions,
  GroupContentDecision,
  ReceiveCommit,
} from './cipher-contracts';

export interface CipherReceiveHost {
  readonly userId: string;
  readonly deviceId: number;
  readonly lock: KeyedLock;
  readonly storage: SignalProtocolLocalStore;
  readonly sesameManager: SesameManager;
  readonly senderKeyManager: SenderKeyManager;
  readonly groupSenderKeys: GroupSenderKeyOperations;
  readonly logger: Required<Logger>;
  readonly groupReceiveEvaluator?: GroupReceiveEvaluator;
  getResolvedContentAdapter(): SignalProtocolContentAdapter;
  getDirectConversationId(otherUserId: string): string;
  encodeLosslessPlaintext(bytes: Uint8Array): string;
  installDistribution(
    senderUserId: string,
    senderDeviceId: number,
    distribution: NonNullable<InspectedSignalProtocolContent['senderKeyDistribution']>,
    stopSignal?: AbortSignal
  ): Promise<string>;
  decryptPairwise(sesameMessage: SesameMessage, seed?: ReceiveWorkSeed): Promise<string>;
}

/**
 * Decrypt one envelope and commit its receive record in the same store
 * transaction as the ratchet step.
 */
export async function commitEnvelopeAt(
  host: CipherReceiveHost,
  envelope: Envelope,
  arrivedSealed: boolean,
  options: EnvelopeCommitOptions
): Promise<EnvelopeCommit> {
  const { stopSignal, work } = options;
  if (envelope.messageType === 'unidentified_sender') {
    const innerEnvelope = await unsealEnvelope(host, envelope, options.sealedSender);
    if (innerEnvelope.messageType === 'retry_request') {
      throw new SealedRetryRequestReceived(innerEnvelope);
    }
    try {
      return await commitEnvelopeAt(host, innerEnvelope, true, { ...options, sealedSender: undefined });
    } catch (error) {
      attachUnsealedEnvelope(error, innerEnvelope);
      throw error;
    }
  }

  const validMessageTypes = [
    'prekey_bundle',
    'ciphertext',
    'sender_key',
    'unidentified_sender',
  ] as const;
  if (!validMessageTypes.includes(envelope.messageType as (typeof validMessageTypes)[number])) {
    throw new EncryptionError(
      `Unknown message type: ${envelope.messageType}`,
      EncryptionErrorCode.INVALID_CIPHERTEXT,
      { messageType: envelope.messageType, senderId: envelope.senderUserId }
    );
  }

  const lockKey = `decrypt:${envelope.senderUserId}:${envelope.senderDeviceId}`;

  return acquireUntilStopped(host.lock, lockKey, async (): Promise<EnvelopeCommit> => {
    host.logger.debug('Handling incoming envelope', {
      category: 'E2EE',
      data: {
        envelopeId: envelope.id,
        senderId: envelope.senderUserId,
        senderDeviceId: envelope.senderDeviceId,
        messageType: envelope.messageType,
      },
    });

    const existing = work ? await host.storage.getReceiveWork(work.workId) : null;
    if (existing && existing.plaintext === undefined) return { kind: 'settled', record: existing };
    const seed = work?.seed(envelope, arrivedSealed);

    let plaintext: string;
    let transportGroupId: string | null = null;
    let record: ReceiveWorkRecord | null = existing;
    if (existing) {
      plaintext = existing.plaintext!;
      if (envelope.messageType === 'sender_key') {
        transportGroupId =
          existing.groupId ??
          (await resolveFramedGroup(host, envelope, envelopeCiphertextBytes(envelope.ciphertext)));
      }
    } else {
      if (envelope.messageType === 'sender_key') {
        const group = await decryptGroup(host, envelope, seed, work?.admit, stopSignal);
        if (group === null) return { kind: 'refused' };
        plaintext = group.plaintext;
        transportGroupId = group.groupId;
      } else {
        const sesameMessage = toSesameMessage(host, envelope);
        const decrypt = () => host.decryptPairwise(sesameMessage, seed);
        const pairwise = work ? await work.admit(null, decrypt) : { value: await decrypt() };
        if (pairwise === null) return { kind: 'refused' };
        plaintext = pairwise.value;
      }
      if (work) {
        record = await host.storage.getReceiveWork(work.workId);
        if (!record) throw new Error('The store did not commit the receive record');
      }
    }

    const receivedAt = record?.receivedAt ?? Date.now();
    const sender = {
      messageId: envelope.id || `${envelope.senderUserId}-${receivedAt}`,
      senderUserId: envelope.senderUserId,
      senderDeviceId: envelope.senderDeviceId,
    };

    let inspected: InspectedSignalProtocolContent;
    try {
      inspected = host.getResolvedContentAdapter().inspectContent(plaintext);
      checkCommittedContent(
        host.userId,
        envelope.senderUserId,
        envelope.timestamp,
        inspected,
        transportGroupId
      );
    } catch (error) {
      return { kind: 'denied', error: error as Error, record, ...sender };
    }

    const distribution = inspected.senderKeyDistribution;
    let distributionGroupId: string | null = null;
    if (distribution && (record === null || isSignalProtocolRelayOrigin(record.origin))) {
      distributionGroupId = await host.installDistribution(
        envelope.senderUserId,
        envelope.senderDeviceId,
        distribution,
        stopSignal
      );
    } else if (distribution) {
      distributionGroupId = extractGroupId(distribution.groupId);
    }

    recordServerClockSample(envelope.serverTimestamp, receivedAt, { source: 'envelope' });

    return {
      kind: 'committed',
      record,
      reused: existing !== null,
      content: {
        ...sender,
        messageType: envelope.messageType as CommittedContent['messageType'],
        ...(envelope.serverTimestamp !== undefined && {
          serverTimestamp: envelope.serverTimestamp,
        }),
        arrivedSealed,
        plaintext,
        inspected,
        transportGroupId,
        distributionGroupId,
        receivedAt,
      },
    };
  }, stopSignal);
}

/** Restore committed content from a stored receive record without decrypting again. */
export async function restoreCommittedRecord(
  host: CipherReceiveHost,
  record: ReceiveWorkRecord,
  stopSignal?: AbortSignal
): Promise<Extract<EnvelopeCommit, { kind: 'committed' | 'denied' }>> {
  const { plaintext, senderUserId, senderDeviceId, messageType, messageId } = record;
  if (
    plaintext === undefined ||
    senderUserId === undefined ||
    senderDeviceId === undefined ||
    messageType === undefined ||
    messageId === undefined
  ) {
    throw new Error('A receive record without content or sender cannot be restored');
  }
  const sender = { messageId, senderUserId, senderDeviceId };
  const transportGroupId = messageType === 'sender_key' ? (record.groupId ?? null) : null;
  let inspected: InspectedSignalProtocolContent;
  try {
    inspected = host.getResolvedContentAdapter().inspectContent(plaintext);
    checkCommittedContent(host.userId, senderUserId, record.senderTimestamp, inspected, transportGroupId);
  } catch (error) {
    return { kind: 'denied', error: error as Error, record, ...sender };
  }
  const distribution = inspected.senderKeyDistribution;
  let distributionGroupId: string | null = null;
  if (distribution && isSignalProtocolRelayOrigin(record.origin)) {
    distributionGroupId = await host.installDistribution(
      senderUserId,
      senderDeviceId,
      distribution,
      stopSignal
    );
  } else if (distribution) {
    distributionGroupId = extractGroupId(distribution.groupId);
  }
  return {
    kind: 'committed',
    record,
    reused: true,
    content: {
      ...sender,
      messageType,
      ...(record.serverTimestamp !== undefined && { serverTimestamp: record.serverTimestamp }),
      arrivedSealed: record.arrivedSealed === true,
      plaintext,
      inspected,
      transportGroupId,
      distributionGroupId,
      receivedAt: record.receivedAt,
    },
  };
}

/** Decide on committed managed-group content against verified group state. */
export async function decideCommittedGroupContent(
  host: CipherReceiveHost,
  content: CommittedContent
): Promise<GroupContentDecision> {
  const resolvedGroupId =
    content.transportGroupId ??
    (content.inspected.senderKeyDistributionOnly === false ? content.distributionGroupId : null);
  const claim = classifyGroupContent(
    content.messageType === 'sender_key' ? content.transportGroupId : null,
    content.inspected
  );
  if (!claim) return { kind: 'authorized', groupId: resolvedGroupId };
  if (!host.groupReceiveEvaluator) {
    return { kind: 'denied', error: new GroupReceiveRefusedError('configuration') };
  }
  const verdict = await host.groupReceiveEvaluator({
    claim,
    senderId: content.senderUserId,
    senderDeviceId: content.senderDeviceId,
  });
  if (verdict.kind === 'authorized') {
    return { kind: 'authorized', groupId: claim.transcript ? resolvedGroupId : verdict.groupId };
  }
  if (verdict.kind === 'denied') {
    return { kind: 'denied', error: new GroupReceiveRefusedError(verdict.reason) };
  }
  const group = groupOfContext(claim);
  return {
    kind: 'unavailable',
    error: new GroupReceiveUnavailableError(verdict.reason, verdict.retryAfterMs, content.messageId),
    groupId: 'groupId' in group ? group.groupId : claim.groupId!,
  };
}

/** Build the DecryptedEnvelope delivered to the application for authorized content. */
export function buildDecryptedEnvelope(
  host: CipherReceiveHost,
  content: CommittedContent,
  resolvedGroupId: string | null
): DecryptedEnvelope {
  const transportGroupOnly =
    content.messageType === 'sender_key' && content.senderUserId !== host.userId;
  const conversationId =
    (transportGroupOnly ? resolvedGroupId : content.inspected?.conversationId) ||
    resolvedGroupId ||
    host.getDirectConversationId(content.senderUserId);
  const contentTimestamp = content.inspected?.timestamp;

  return {
    messageId: content.messageId,
    sessionId: ProtocolAddress.toString(
      ProtocolAddress.create(content.senderUserId, content.senderDeviceId)
    ),
    senderId: content.senderUserId,
    senderDeviceId: content.senderDeviceId,
    conversationId,
    content: content.plaintext,
    timestamp: typeof contentTimestamp === 'number' ? contentTimestamp : content.receivedAt,
    ...(content.serverTimestamp !== undefined && { serverTimestamp: content.serverTimestamp }),
    receivedAt: content.receivedAt,
    isGroup: resolvedGroupId !== null,
    arrivedSealed: content.arrivedSealed,
    messageType: content.messageType,
  };
}

/** Decrypt a pairwise message via SESAME. */
export async function decryptPairwiseMessage(
  host: CipherReceiveHost,
  sesameMessage: SesameMessage,
  seed?: ReceiveWorkSeed
): Promise<string> {
  try {
    const plaintextBytes = await host.sesameManager.receive(sesameMessage, seed);
    const plaintext = host.encodeLosslessPlaintext(plaintextBytes);

    host.logger.debug('Message received and decrypted', {
      category: 'E2EE',
      data: {
        senderUserId: sesameMessage.senderUserId,
        senderDeviceId: sesameMessage.senderDeviceId,
      },
    });

    return plaintext;
  } catch (error) {
    if (error instanceof EncryptionError) {
      throw error;
    }
    throw new EncryptionError(
      'Failed to decrypt message',
      EncryptionErrorCode.DECRYPTION_FAILED,
      {
        originalError: error as Error,
        senderUserId: sesameMessage.senderUserId,
      }
    );
  }
}

async function unsealEnvelope(
  host: CipherReceiveHost,
  envelope: Envelope,
  sealedSenderConfig: SealedSenderConfig | undefined
): Promise<Envelope> {
  if (!sealedSenderConfig || sealedSenderConfig.trustRoots.length === 0) {
    throw new EncryptionError(
      'Received sealed sender message but no trust roots configured',
      EncryptionErrorCode.INVALID_CIPHERTEXT,
      { messageType: envelope.messageType }
    );
  }

  const identityKeyPair = await host.storage.getIdentityKey();
  if (!identityKeyPair) {
    throw new EncryptionError(
      'No identity key pair for sealed sender decryption',
      EncryptionErrorCode.DECRYPTION_FAILED
    );
  }

  const recipientPrivateKeyBytes = base64ToBytes(identityKeyPair.dhKey.privateKey);
  const ciphertextStr =
    typeof envelope.ciphertext === 'string'
      ? envelope.ciphertext
      : CryptoUtils.bytesToBase64(envelope.ciphertext);

  const unsealed = await unsealMessage(
    ciphertextStr,
    recipientPrivateKeyBytes,
    host.userId,
    host.deviceId,
    sealedSenderConfig,
    envelope.serverTimestamp,
    host.logger
  );

  return reconstructEnvelope(envelope, unsealed);
}

function checkCommittedContent(
  localUserId: string,
  senderUserId: string,
  envelopeTimestamp: number | undefined,
  inspected: InspectedSignalProtocolContent,
  transportGroupId: string | null
): void {
  const contentTimestamp = inspected?.timestamp;
  if (
    envelopeTimestamp !== undefined &&
    typeof contentTimestamp === 'number' &&
    envelopeTimestamp !== contentTimestamp
  ) {
    throw new EncryptionError(
      `Timestamp mismatch: envelope=${envelopeTimestamp}, content=${contentTimestamp}. Potential replay attack.`,
      EncryptionErrorCode.REPLAY_DETECTED
    );
  }

  refuseSyncFromOtherAccount(inspected, senderUserId, localUserId);

  if (inspected.senderKeyDistribution && transportGroupId !== null) {
    throw new EncryptionError(
      'Sender-key distributions require pairwise encryption',
      EncryptionErrorCode.INVALID_CIPHERTEXT
    );
  }
}

export function toSesameMessage(host: CipherReceiveHost, envelope: Envelope): SesameMessage {
  const sessionId = `${envelope.senderUserId}:${envelope.senderDeviceId}`;
  return {
    senderUserId: envelope.senderUserId,
    senderDeviceId: envelope.senderDeviceId,
    recipientUserId: host.userId,
    recipientDeviceId: host.deviceId,
    sessionId,
    ciphertext: envelopeCiphertextBytes(envelope.ciphertext),
    isInitiating: envelope.messageType === 'prekey_bundle',
    initHeader: null,
    timestamp: envelope.timestamp,
  };
}

async function resolveFramedGroup(
  host: CipherReceiveHost,
  envelope: Envelope,
  framedBytes: Uint8Array
): Promise<string> {
  const groupId = await host.senderKeyManager.resolveGroupForFramedMessage(
    framedBytes,
    envelope.senderUserId,
    envelope.senderDeviceId
  );
  if (groupId === null) {
    throw new EncryptionError(
      `No sender key from ${envelope.senderUserId} matches this group message - request key distribution`,
      EncryptionErrorCode.SESSION_NOT_FOUND
    );
  }
  return groupId;
}

async function decryptGroup(
  host: CipherReceiveHost,
  envelope: Envelope,
  seed?: ReceiveWorkSeed,
  admit?: ReceiveCommit['admit'],
  stopSignal?: AbortSignal
): Promise<{
  plaintext: string;
  groupId: string;
} | null> {
  const framedBytes = envelopeCiphertextBytes(envelope.ciphertext);
  const groupId = await resolveFramedGroup(host, envelope, framedBytes);

  return host.groupSenderKeys.run(groupId, async (rawGroupId) => {
    const decrypt = async () => {
      try {
        return await host.senderKeyManager.decryptGroupMessage(
          rawGroupId,
          envelope.senderUserId,
          envelope.senderDeviceId,
          framedBytes,
          seed
        );
      } catch (error) {
        const err = error as Error;
        if (err.message?.includes('SENDER_KEY_NOT_FOUND')) {
          throw new EncryptionError(
            `No sender key from ${envelope.senderUserId} for group ${rawGroupId} - request key distribution`,
            EncryptionErrorCode.SESSION_NOT_FOUND,
            { originalError: err }
          );
        }
        if (err.message?.includes('INVALID_SIGNATURE')) {
          throw new EncryptionError(
            `Invalid signature on group message from ${envelope.senderUserId}`,
            EncryptionErrorCode.DECRYPTION_FAILED,
            { originalError: err }
          );
        }
        if (err.message?.includes('MESSAGE_TOO_OLD')) {
          throw new EncryptionError(
            'Cannot decrypt old group message (forward secrecy)',
            EncryptionErrorCode.DECRYPTION_FAILED,
            { originalError: err }
          );
        }
        throw new EncryptionError(
          `Failed to decrypt group message from ${envelope.senderUserId}`,
          EncryptionErrorCode.DECRYPTION_FAILED,
          { originalError: err }
        );
      }
    };
    const admitted = admit ? await admit(rawGroupId, decrypt) : { value: await decrypt() };
    if (admitted === null) return null;

    host.logger.debug('Decrypted group message', {
      category: 'E2EE',
      data: {
        groupId: rawGroupId,
        senderId: envelope.senderUserId,
      },
    });

    return { plaintext: admitted.value, groupId: rawGroupId };
  }, stopSignal).catch((error: unknown) => {
    attachFailedGroup(error, extractGroupId(groupId));
    throw error;
  });
}
