/**
 * Linked-device sync delivery and consumption operations for
 * SignalProtocolServiceCipher.
 *
 * Extracted from client/signal-service-cipher.ts so own-device sync copy
 * preparation, stale-device repair, and incoming sync consumption have one owner.
 */

import type { KeyedLock } from '../../internal/concurrency/keyed-lock';
import * as CryptoUtils from '../../internal/crypto';
import {
  withAcceptedSyncDevices,
  type GroupKeySyncDevice,
} from '../../internal/groups/key-sync-ledger';
import type { SesameManager, SesameMessage } from '../../internal/sesame/types';
import {
  reconcileOutgoingSyncMessages,
  type StoredOutgoingDeviceMessage,
} from '../../local/store/reliability';
import type { Logger } from '../../logger';
import { admitRequestsFor } from '../../remote/signal-relay/request-admission';
import type { SignalProtocolRelayServer } from '../../remote/signal-relay/types';
import {
  EncryptionError,
  EncryptionErrorCode,
  type SignalProtocolLocalStore,
} from '../../types';
import type {
  GroupKeySyncInput,
  SignalProtocolContentAdapter,
} from '../contracts/content-adapter';
import {
  consumeFirstSync,
  type HostedSignalProtocolRelayFirstSyncCallback,
} from '../core/first-sync-bundle';
import type { KnownOwnDevice } from '../groups/group-key-sync';
import { checkNewSendTimestamp } from '../send/send-timestamp';
import type { SignalProtocolRelayPostAcceptance } from '../signal-relay-wire/signal-relay-acceptance';
import {
  acquireUntilStopped,
  SignalProtocolRelayWorkStopped,
  type SignalProtocolRelayWork,
} from '../signal-relay-wire/signal-relay-work';
import { applyVerificationStateSync } from '../core/verification-state-sync';
import {
  acceptedSyncDevices,
  getEnvelopeMessageType,
  isConclusiveDeviceRejection,
  repairMessageId,
  type CommittedContent,
  type DevicePostControl,
  type SendSessionCallbacks,
  type SyncCopyRepair,
  type SyncPayloadTarget,
} from './cipher-contracts';

const GROUP_KEY_SYNC_MASTER_KEY_LENGTH = 32;

export interface CipherSyncHost {
  readonly userId: string;
  readonly deviceId: number;
  readonly lock: KeyedLock;
  readonly storage: SignalProtocolLocalStore;
  readonly sesameManager: SesameManager;
  readonly signalProtocolRelay?: SignalProtocolRelayServer;
  readonly logger: Required<Logger>;
  readonly sessionCallbacks?: SendSessionCallbacks;
  readonly groupKeySyncReceiver?: (
    input: GroupKeySyncInput,
    sender: KnownOwnDevice
  ) => Promise<void>;
  readonly firstSyncReceiver?: HostedSignalProtocolRelayFirstSyncCallback;
  getResolvedContentAdapter(): SignalProtocolContentAdapter;
  declaresDeviceSets(): boolean;
  localOwnDevices(): Promise<Array<{ deviceId: number }>>;
  readOwnDeviceList(
    sessions: SendSessionCallbacks | undefined,
    stopSignal?: AbortSignal
  ): Promise<Array<{ deviceId: number }>>;
  sendDeclaredSyncPayload(
    payloadBytes: Uint8Array,
    timestamp: number,
    target?: SyncPayloadTarget
  ): Promise<GroupKeySyncDevice[]>;
  sendPhase<T extends { recipientUserId: string; recipientDeviceId: number }, R>(
    messages: readonly T[],
    task: (message: T) => Promise<R>,
    phase: 'pre-message' | 'device' | 'sync',
    stopSignal?: AbortSignal
  ): Promise<R[]>;
  postToSignalProtocolRelay<T>(
    send: () => Promise<T>,
    sealed: boolean,
    control: DevicePostControl
  ): Promise<T>;
  inRepairTurn<T>(userId: string, operation: () => Promise<T>): Promise<T>;
  archiveDeviceSession(userId: string, deviceId: number, stopSignal?: AbortSignal): Promise<void>;
  postSyncCopy(
    signalProtocolRelay: SignalProtocolRelayServer,
    message: StoredOutgoingDeviceMessage,
    control: DevicePostControl
  ): Promise<SignalProtocolRelayPostAcceptance>;
}

/** A stored sync copy that names the registration of the own device's current session. */
export async function prepareStoredSyncMessage(
  host: CipherSyncHost,
  message: SesameMessage,
  clientMessageId?: string
): Promise<StoredOutgoingDeviceMessage> {
  const stored: StoredOutgoingDeviceMessage = {
    recipientUserId: message.recipientUserId,
    recipientDeviceId: message.recipientDeviceId,
    timestamp: message.timestamp,
    ...(clientMessageId !== undefined && { clientMessageId }),
    ciphertext:
      typeof message.ciphertext === 'string'
        ? message.ciphertext
        : CryptoUtils.bytesToBase64(message.ciphertext),
    messageType: getEnvelopeMessageType(message.ciphertext),
  };
  const registrationId = await host.sesameManager.getRemoteRegistrationId(
    message.recipientUserId,
    message.recipientDeviceId
  );
  if (registrationId !== undefined) stored.recipientRegistrationId = registrationId;
  return stored;
}

/** Upload encrypted sync messages to linked own devices with stale-device repair. */
export async function uploadSyncMessages(
  host: CipherSyncHost,
  syncMessages: SesameMessage[],
  payloadBytes: Uint8Array,
  timestamp: number,
  target?: SyncPayloadTarget
): Promise<GroupKeySyncDevice[]> {
  const stopSignal = target?.stopSignal;
  const signalProtocolRelay = host.signalProtocolRelay;
  if (!signalProtocolRelay || syncMessages.length === 0) {
    return [];
  }

  const prepared = await Promise.all(
    syncMessages.map((message) => prepareStoredSyncMessage(host, message))
  );
  const replacements = new Map<number, StoredOutgoingDeviceMessage>();
  const repair: SyncCopyRepair = {
    sessions: host.sessionCallbacks,
    rebuild: async (deviceId) => {
      const [message] = await host.sesameManager.sendToLocalOtherDevices(payloadBytes, {
        clientTimestamp: timestamp,
        includeSyncMessages: false,
        listedDeviceIds: [deviceId],
      });
      const fresh = message && (await prepareStoredSyncMessage(host, message));
      if (fresh) replacements.set(deviceId, fresh);
      return fresh;
    },
  };
  const posted = await host.sendPhase(
    prepared,
    async (message) => {
      const control = {
        ...(stopSignal && { stopSignal }),
        ...(target?.checkCopy && { checkCopy: target.checkCopy }),
      };
      if (!(await postSyncMessage(host, signalProtocolRelay, message, control, repair))) {
        return undefined;
      }
      const copy = replacements.get(message.recipientDeviceId) ?? message;
      target?.accepted?.push(...acceptedSyncDevices([copy]));
      target?.acceptedDeviceIds?.push(copy.recipientDeviceId);
      return copy;
    },
    'sync',
    stopSignal
  );
  return acceptedSyncDevices(posted);
}

/** Post one sync copy to an own device, refreshing once if refused as stale. */
export async function postSyncMessage(
  host: CipherSyncHost,
  signalProtocolRelay: SignalProtocolRelayServer,
  message: StoredOutgoingDeviceMessage,
  control: DevicePostControl,
  repair: SyncCopyRepair,
  gate?: (postMessageId: string | undefined) => () => Promise<void>
): Promise<SignalProtocolRelayPostAcceptance | undefined> {
  const controlOf = (copy: StoredOutgoingDeviceMessage): DevicePostControl =>
    gate ? { ...control, beforeRequest: gate(copy.clientMessageId) } : control;
  try {
    return await host.postSyncCopy(signalProtocolRelay, message, controlOf(message));
  } catch (error) {
    if (!isConclusiveDeviceRejection(error)) throw error;
  }
  let refused = message;
  const sessions = repair.sessions;
  const replacement = sessions
    ? await host.inRepairTurn(message.recipientUserId, () =>
        repairRefusedSyncCopyInTurn(host, message, repair, sessions)
      )
    : undefined;
  if (replacement === 'no-transcript') return undefined;
  if (replacement) {
    try {
      return await host.postSyncCopy(signalProtocolRelay, replacement, controlOf(replacement));
    } catch (error) {
      if (!isConclusiveDeviceRejection(error)) throw error;
    }
    refused = replacement;
  }
  await host.archiveDeviceSession(
    refused.recipientUserId,
    refused.recipientDeviceId,
    control.stopSignal
  );
  if (repair.intentId !== undefined) {
    const removed = [refused.recipientDeviceId];
    await reconcileOutgoingSyncMessages(host.storage, repair.intentId, removed, []);
  }
  host.logger.warn('The relay refused a sync copy to a stale own device', {
    category: 'E2EE',
    data: { deviceId: refused.recipientDeviceId },
  });
  return undefined;
}

/** Send one relay request of a sync copy to an own device. */
export async function postSyncCopy(
  host: CipherSyncHost,
  signalProtocolRelay: SignalProtocolRelayServer,
  message: StoredOutgoingDeviceMessage,
  control: DevicePostControl
): Promise<SignalProtocolRelayPostAcceptance> {
  control.checkCopy?.(message);
  const release =
    control.beforeRequest && message.clientMessageId !== undefined
      ? admitRequestsFor(signalProtocolRelay, message.clientMessageId, control.beforeRequest)
      : undefined;
  try {
    return await postSyncCopyRequest(host, signalProtocolRelay, message, control);
  } finally {
    release?.();
  }
}

export function postSyncCopyRequest(
  host: CipherSyncHost,
  signalProtocolRelay: SignalProtocolRelayServer,
  message: StoredOutgoingDeviceMessage,
  control: DevicePostControl
): Promise<SignalProtocolRelayPostAcceptance> {
  return host.postToSignalProtocolRelay(
    () =>
      signalProtocolRelay.send({
        targetUserId: message.recipientUserId,
        targetDeviceId: message.recipientDeviceId,
        senderUserId: host.userId,
        senderDeviceId: host.deviceId,
        ciphertext: message.ciphertext,
        messageType: message.messageType,
        deliveryClass: 'background-sync',
        timestamp: message.timestamp,
        ...(message.clientMessageId !== undefined && {
          clientMessageId: message.clientMessageId,
        }),
        ...(message.recipientRegistrationId !== undefined && {
          recipientRegistrationId: message.recipientRegistrationId,
        }),
        ...(control.declaredDeviceIds && { declaredDeviceIds: control.declaredDeviceIds }),
      }),
    false,
    control
  );
}

/** Post a sync payload to this account's other devices. */
export async function sendSyncPayloadToLocalOtherDevices(
  host: CipherSyncHost,
  payloadBytes: Uint8Array,
  timestamp: number,
  target?: SyncPayloadTarget
): Promise<GroupKeySyncDevice[]> {
  if (!host.signalProtocolRelay) {
    return [];
  }
  if (host.declaresDeviceSets()) {
    return host.sendDeclaredSyncPayload(payloadBytes, timestamp, target);
  }

  const listed = await host.readOwnDeviceList(host.sessionCallbacks, target?.stopSignal);
  const syncMessages = await host.sesameManager.sendToLocalOtherDevices(payloadBytes, {
    clientTimestamp: timestamp,
    includeSyncMessages: false,
    listedDeviceIds: listed
      .map((device) => device.deviceId)
      .filter((deviceId) => target?.deviceIds?.includes(deviceId) ?? true),
  });
  return uploadSyncMessages(host, syncMessages, payloadBytes, timestamp, target);
}

/** List local unremoved own devices with their current session registration IDs. */
export async function localOwnSyncDevices(
  host: CipherSyncHost
): Promise<Array<{ deviceId: number; registrationId?: number }>> {
  const devices = [];
  for (const { deviceId } of await host.localOwnDevices()) {
    const registrationId = await host.sesameManager.getRemoteRegistrationId(host.userId, deviceId);
    devices.push({ deviceId, ...(registrationId !== undefined && { registrationId }) });
  }
  return devices;
}

/** Post the key of one managed group to the other own devices. */
export async function sendGroupKeySyncToLocalOtherDevices(
  host: CipherSyncHost,
  input: GroupKeySyncInput,
  deviceIds?: readonly number[],
  stopSignal?: AbortSignal
): Promise<GroupKeySyncDevice[]> {
  const accepted: GroupKeySyncDevice[] = [];
  try {
    const timestamp = Date.now();
    const payloadBytes = host.getResolvedContentAdapter().serializeGroupKeySync(input);
    return await sendSyncPayloadToLocalOtherDevices(host, payloadBytes, timestamp, {
      ...(deviceIds && { deviceIds }),
      readOwnListWithoutRecord: deviceIds === undefined,
      ...(stopSignal && { stopSignal }),
      accepted,
    });
  } catch (error) {
    throw withAcceptedSyncDevices(error, accepted);
  }
}

/** Send a serialized first sync to one listed own device. */
export async function sendFirstSyncToOwnDevice(
  host: CipherSyncHost,
  payloadBytes: Uint8Array,
  deviceId: number,
  timestamp: number,
  options: {
    readonly stopSignal?: AbortSignal;
    readonly checkCopy?: (copy: StoredOutgoingDeviceMessage) => void;
  } = {}
): Promise<'accepted' | 'unlisted' | 'not-accepted'> {
  const { stopSignal, checkCopy } = options;
  if (!host.signalProtocolRelay) return 'not-accepted';
  if (stopSignal?.aborted) throw new SignalProtocolRelayWorkStopped();
  const listed = await host.readOwnDeviceList(host.sessionCallbacks, stopSignal);
  if (!listed.some((device) => device.deviceId === deviceId)) return 'unlisted';
  if (stopSignal?.aborted) throw new SignalProtocolRelayWorkStopped();
  const acceptedDeviceIds: number[] = [];
  const target: SyncPayloadTarget = {
    deviceIds: [deviceId],
    acceptedDeviceIds,
    ...(stopSignal && { stopSignal }),
    ...(checkCopy && { checkCopy }),
  };
  if (host.declaresDeviceSets()) {
    await host.sendDeclaredSyncPayload(payloadBytes, timestamp, target);
  } else {
    const syncMessages = await host.sesameManager.sendToLocalOtherDevices(payloadBytes, {
      clientTimestamp: timestamp,
      includeSyncMessages: false,
      listedDeviceIds: [deviceId],
    });
    await uploadSyncMessages(host, syncMessages, payloadBytes, timestamp, target);
  }
  return acceptedDeviceIds.includes(deviceId) ? 'accepted' : 'not-accepted';
}

/** Send a timestamp-checked sync payload to local other devices. */
export async function sendCheckedTimestampSyncPayload(
  host: CipherSyncHost,
  timestamp: number,
  serialize: (adapter: SignalProtocolContentAdapter) => Uint8Array
): Promise<void> {
  checkNewSendTimestamp({ timestamp });
  const payloadBytes = serialize(host.getResolvedContentAdapter());
  await sendSyncPayloadToLocalOtherDevices(host, payloadBytes, timestamp);
}

/** Consume committed GroupKeySync content from an own device. */
export async function consumeGroupKeySyncContent(
  host: CipherSyncHost,
  content: CommittedContent
): Promise<boolean> {
  const sync = content.inspected.sync;
  if (sync?.type !== 'groupKeySync') return false;
  const key = sync.groupKey;
  if (!key || !host.groupKeySyncReceiver) return true;
  if (
    !(key.masterKey instanceof Uint8Array) ||
    key.masterKey.length !== GROUP_KEY_SYNC_MASTER_KEY_LENGTH ||
    !Number.isSafeInteger(key.revision) ||
    key.revision < 0
  ) {
    host.logger.warn('A group key sync carried a malformed group key', {
      category: 'E2EE',
      data: {
        behavior: 'GROUP_KEY_SYNC_MALFORMED',
        senderDeviceId: content.senderDeviceId,
      },
    });
    return true;
  }
  const registrationId = await host.sesameManager.getRemoteRegistrationId(
    content.senderUserId,
    content.senderDeviceId
  );
  await host.groupKeySyncReceiver(key, {
    deviceId: content.senderDeviceId,
    ...(registrationId !== undefined && { registrationId }),
  });
  return true;
}

/** Consume committed first-sync content from device 1 under the first-sync lock. */
export async function consumeFirstSyncContent(
  host: CipherSyncHost,
  content: CommittedContent,
  work?: SignalProtocolRelayWork
): Promise<boolean> {
  const sync = content.inspected.sync;
  if (sync?.type !== 'firstSync') return false;
  await acquireUntilStopped(
    host.lock,
    'first-sync',
    () =>
      consumeFirstSync({
        storage: host.storage,
        logger: host.logger,
        receiver: host.firstSyncReceiver,
        input: sync.firstSync,
        senderDeviceId: content.senderDeviceId,
        ...(work && { call: (receive: () => void | Promise<void>) => work.callApp(receive) }),
      }),
    work?.stopSignal
  );
  return true;
}

/** Apply committed verification state sync content from an own device. */
export async function applyVerificationStateSyncContent(
  host: CipherSyncHost,
  content: CommittedContent
): Promise<void> {
  await applyVerificationStateSync({
    storage: host.storage,
    ownUserId: host.userId,
    senderUserId: content.senderUserId,
    sync: content.inspected.sync,
    logger: host.logger,
  });
}

async function repairRefusedSyncCopyInTurn(
  host: CipherSyncHost,
  refused: StoredOutgoingDeviceMessage,
  repair: SyncCopyRepair,
  sessions: SendSessionCallbacks
): Promise<StoredOutgoingDeviceMessage | 'no-transcript'> {
  const refreshed = await sessions.refreshStaleSession(
    refused.recipientUserId,
    refused.recipientDeviceId
  );
  if (!refreshed) {
    throw new EncryptionError(
      'Failed to refresh a rejected own device',
      EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED,
      { recipientUserId: refused.recipientUserId }
    );
  }
  const fresh = await repair.rebuild(refused.recipientDeviceId);
  if (fresh === 'no-transcript') {
    if (repair.intentId !== undefined) {
      const removed = [refused.recipientDeviceId];
      await reconcileOutgoingSyncMessages(host.storage, repair.intentId, removed, []);
    }
    return fresh;
  }
  if (!fresh) {
    throw new EncryptionError(
      'Failed to encrypt a sync copy again for a refreshed own device',
      EncryptionErrorCode.SESSION_ESTABLISHMENT_FAILED,
      { recipientUserId: refused.recipientUserId }
    );
  }
  if (refused.clientMessageId !== undefined) {
    fresh.clientMessageId = repairMessageId(refused.clientMessageId);
  }
  if (repair.intentId !== undefined) {
    const removed = [refused.recipientDeviceId];
    await reconcileOutgoingSyncMessages(host.storage, repair.intentId, removed, [fresh]);
  }
  return fresh;
}
