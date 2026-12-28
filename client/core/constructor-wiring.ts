/**
 * DefaultSignalProtocolClient constructor subsystem wiring.
 *
 * Builds the retry scheduler, resend-job driver, send-intent driver, receive
 * queue, group store/manager session factory, and cipher/endorsement callbacks.
 */

import { base64ToBytes, bytesToHex } from '../../internal/crypto';
import {
  deriveGroupId,
  deriveGroupSecretParams,
  getGroupPublicParams,
} from '../../internal/protocol/zk/groups';
import {
  deserializeEndorsementsResponse,
  MIN_ENDORSEMENT_RESPONSE_LIFETIME_SECONDS,
} from '../../internal/protocol/zk/groups/group-send-endorsement';
import { SERVICE_ID_ACI } from '../../internal/protocol/zk/groups/uid-struct';
import { createGroupId } from '../../internal/groups';
import { GroupManager, type GroupStateStore } from '../../internal/groups/manager';
import { SignalProtocolGroupStateStore } from '../../internal/groups/sdk-store';
import { decodeGroupTrustRoot } from '../../internal/groups/trust-root';
import { EncryptionError, EncryptionErrorCode } from '../../types';
import { deriveAccessKey } from '../../internal/protocol/sealed-sender/delivery-token';
import { callHook } from '../contracts/event-hooks';
import { GroupFetcher } from '../groups/group-fetcher';
import { deleteGroupKeySyncWithRecord, GroupKeySync } from '../groups/group-key-sync';
import { observeGroupInitStatus } from '../groups/group-init-status';
import {
  createGroupMembershipChecker,
  createGroupReceiveEvaluator,
  type GroupMembershipChecker,
  type GroupReceiveEvaluator,
} from '../groups/group-receive-authorization';
import * as GroupOps from '../groups/groups';
import { ReceiveQueue } from '../receive/receive-queue';
import { ResendJobDriver } from '../retry/recovery-driver';
import { RetryRequestScheduler } from '../retry/retry-request-lifecycle';
import * as RetryOps from '../retry';
import { retryRequestPost } from '../retry/retry-request-envelope';
import { SendIntentDriver } from '../send/send-intent-driver';
import { resolveReceiveQueuePolicy } from '../contracts/storage-protection';
import type { GroupAuthority } from '../groups/group-authority';
import type { SignalProtocolClientConfig } from '../config';
import type { ClientCoreHost } from './client-host';
import * as GroupWiringOps from './group-wiring';
import * as LifecycleOps from './lifecycle';
import * as LinkedDeviceSyncOps from './linked-device-sync';
import * as ReceiptControllerOps from './receipt-controller';

export type GroupSessionFactory = (
  authority: GroupAuthority
) => { manager: GroupManager; endorsementManager?: GroupAuthority['endorsementManager'] };

export function createRetryRequestScheduler(host: ClientCoreHost): RetryRequestScheduler {
  return new RetryRequestScheduler(host.state.signalRelayWork, (work) => {
    const signalProtocolRelay = host.signalProtocolRelay;
    const context = {
      ...ReceiptControllerOps.signalRelayWorkContext(host, work),
      stopSignal: work.stopSignal,
    };
    return {
      storage: host._storage,
      logger: host.logger,
      hooks: work.wrapHooks(host.hooks),
      local: { userId: host.userId, deviceId: host.deviceId },
      send: signalProtocolRelay
        ? retryRequestPost(
            (recipientUserId, recipientDeviceId, payloadBase64) =>
              host.cipher.sealRetryRequest(recipientUserId, recipientDeviceId, payloadBase64),
            signalProtocolRelay,
            (envelope) => signalProtocolRelay.send(envelope),
            (recipientUserId, recipientDeviceId) =>
              host.cipher.recipientRegistrationId(recipientUserId, recipientDeviceId),
            (recipientUserId, recipientDeviceId) =>
              host.refreshRefusedSession(context, recipientUserId, recipientDeviceId)
          )
        : undefined,
      reset: ReceiptControllerOps.retryTerminalReset(host, context),
    };
  });
}

export function createResendJobDriver(host: ClientCoreHost): ResendJobDriver {
  return new ResendJobDriver(host.state.signalRelayWork, (work) => {
    const ctx = ReceiptControllerOps.signalRelayWorkContext(host, work) as RetryOps.RetryContext;
    return {
      storage: host._storage,
      logger: host.logger,
      run: (jobId) =>
        RetryOps.runResendJob(
          ctx,
          jobId,
          host.retryResponseState,
          ReceiptControllerOps.retryCallbacks(host, work.stopSignal, ctx)
        ),
    };
  });
}

export function createSendIntentDriver(host: ClientCoreHost): SendIntentDriver {
  return new SendIntentDriver(
    host.state.signalRelayWork,
    host._storage,
    host.logger,
    (work) => {
      const context = ReceiptControllerOps.signalRelayWorkContext(host, work);
      return {
        end: (clientMessageId, report) =>
          host.cipher.endPastDeadlineIntent(clientMessageId, report),
        replay: async (intent, content, report) => {
          await LinkedDeviceSyncOps.sendWithContext(
            host,
            intent.kind === 'group' ? createGroupId(intent.recipientId) : intent.recipientId,
            content,
            {
              clientMessageId: intent.clientMessageId,
              timestamp: intent.clientTimestamp,
              ...(intent.contentHint !== undefined && { contentHint: intent.contentHint }),
              ...(intent.kind === 'group' && { groupMemberUserIds: intent.groupMemberUserIds }),
            },
            context,
            work.stopSignal,
            report
          );
        },
        resend: (clientMessageId, report) =>
          host.cipher.replayManualResend(clientMessageId, {
            ...(work.stopSignal && { stopSignal: work.stopSignal }),
            report,
          }),
        endResend: (clientMessageId, manualMessageId) =>
          host.cipher.endPastDeadlineManualResend(clientMessageId, manualMessageId),
        report: (event) => callHook(context.hooks, 'onSendOutcome', event),
      };
    }
  );
}

export function createReceiveQueue(
  host: ClientCoreHost,
  config: SignalProtocolClientConfig
): ReceiveQueue {
  return new ReceiveQueue(
    host.state.signalRelayWork,
    resolveReceiveQueuePolicy(config.protocol?.receiveQueue),
    (work) => {
      const ctx = ReceiptControllerOps.receivePassContext(host, work);
      return {
        ctx: {
          ...ctx,
          cipher: host.cipher,
          stopSignal: work.stopSignal,
        },
        state: host.signalRelaySubscriptionState,
        callbacks: host.signalRelaySubscriptionCallbacks(ctx, work.stopSignal),
      };
    },
    () => LifecycleOps.cleanupStaleDeviceRecords(host)
  );
}

export function createGroupStoreAndSessionFactory(
  host: ClientCoreHost,
  config: SignalProtocolClientConfig
): {
  groupStore?: GroupStateStore;
  groupSessionFor?: GroupSessionFactory;
  groupManager?: GroupManager;
} {
  if (!config?.groups) return {};
  const groupConfig = config.groups;
  // Each client write to a group record reports a changed init status.
  // A deleted group record also deletes its key sync ledger value.
  const groupStore = observeGroupInitStatus(
    deleteGroupKeySyncWithRecord(
      config.groups.store ?? new SignalProtocolGroupStateStore(host._storage),
      host._storage
    ),
    {
      isObserved: () => typeof host.hooks.onGroupInitStatus === 'function',
      report: (groupId, status) =>
        callHook(host.hooks, 'onGroupInitStatus', createGroupId(groupId), status),
      logger: host.logger,
    }
  );
  const sessions = new WeakMap<
    GroupAuthority,
    { manager: GroupManager; endorsementManager?: GroupAuthority['endorsementManager'] }
  >();
  const groupSessionFor: GroupSessionFactory = (authority) => {
    const cached = sessions.get(authority);
    if (cached) return cached;
    const capability = host.signalProtocolRelay?.groupServer;
    const server = groupConfig.server ?? capability?.server;
    const issueCredential =
      groupConfig.issueCredential ??
      (capability
        ? () => capability.issueAuthCredential(host._userId, authority.authorityKeyId)
        : undefined);
    const issueProfileKeyCredential =
      groupConfig.issueProfileKeyCredential ??
      (capability
        ? async (request: Uint8Array) => {
            const accessKey = await deriveAccessKey(groupConfig.profileKey);
            await capability.setUnidentifiedAccessKey(host._userId, accessKey);
            return capability.issueProfileKeyCredential(
              host._userId,
              request,
              authority.authorityKeyId
            );
          }
        : undefined);

    if (!server || !issueCredential || !issueProfileKeyCredential) {
      const missing = [
        !server ? 'server' : undefined,
        !issueCredential ? 'issueCredential' : undefined,
        !issueProfileKeyCredential ? 'issueProfileKeyCredential' : undefined,
      ].filter((value): value is string => value !== undefined);
      throw new Error(
        `Groups require the relay.groupServer capability or explicit overrides; missing: ${missing.join(', ')}`
      );
    }
    if (!config.aci) {
      throw new Error('Groups require the client identity ACI; set identity.aci');
    }

    const trustRoot = decodeGroupTrustRoot(authority.trustRoot);
    const endorsementManager = authority.endorsementManager;
    endorsementManager?.assertEndorsementRootPublicKey(trustRoot.endorsementRootPublicKey);

    const manager = new GroupManager({
      store: groupStore,
      authorityKeyId: authority.authorityKeyId,
      server,
      issueCredential,
      credentialPublicKey: trustRoot.credentialPublicKey,
      serverSigningPublicKey: trustRoot.serverSigningPublicKey,
      allowUnauthenticatedGroupHistory: groupConfig.allowUnauthenticatedGroupHistory,
      onConfigurationWarning: groupConfig.onConfigurationWarning,
      aci: config.aci,
      pni: config.pni,
      issueProfileKeyCredential,
      profileKeyCredentialPublicKey: trustRoot.profileKeyCredentialPublicKey,
      profileKey: groupConfig.profileKey,
      onSenderKeyRotation: async (groupId) => {
        await host.groupSenderKeys.run(groupId, (rawGroupId) =>
          GroupOps.rotateGroupSenderKey(
            host.ctx,
            host.senderKeyManager,
            rawGroupId,
            host.config.onGroupSenderKeyRotated
          )
        );
      },
      onEndorsementsInvalidated: endorsementManager
        ? async (groupId) => {
            await endorsementManager.clearGroupEndorsements(groupId);
          }
        : undefined,
    });
    const session = { manager, endorsementManager };
    sessions.set(authority, session);
    return session;
  };
  const groupManager = groupSessionFor(config.groups).manager;
  return { groupStore, groupSessionFor, groupManager };
}

export function wireCipherAndGroupSubsystems(
  host: ClientCoreHost,
  userId: string,
  config: SignalProtocolClientConfig
): {
  groupFetcher?: GroupFetcher;
  groupKeySync?: GroupKeySync;
  groupReceiveEvaluator?: GroupReceiveEvaluator;
  groupMembership: GroupMembershipChecker;
} {
  if (config?.sealedSender) {
    host.cipher.setSealedSenderDeliveryMode(config.sealedSender.deliveryMode ?? 'preferred');
    if (config.sealedSender.onIdentifiedFallback) {
      host.cipher.setSealedSenderIdentifiedFallback(config.sealedSender.onIdentifiedFallback);
    }
  }

  // Set up sealed sender provider if configured
  if (host.isSealedSenderEnabled) {
    host.cipher.setSealedSenderProvider(async () => {
      const certBase64 = await host.fetchSenderCertificate();
      const identityKeyPair = await host._storage.getIdentityKey();
      if (!identityKeyPair) {
        throw new EncryptionError(
          'No identity key pair for sealed sender',
          EncryptionErrorCode.INITIALIZATION_FAILED
        );
      }
      return {
        senderCertificateBase64: certBase64,
        senderIdentityPrivate: base64ToBytes(identityKeyPair.dhKey.privateKey),
        senderIdentityPublic: base64ToBytes(identityKeyPair.dhKey.publicKey),
        config: host.config.sealedSender!,
      };
    });
  }

  if (config?.sealedSender?.contactStateStore) {
    host.cipher.setContactProfileStateStore(config.sealedSender.contactStateStore);
  }

  // Set up endorsement manager if configured
  if (config?.groups?.endorsementManager) {
    host.cipher.setEndorsementManager(
      config.groups.endorsementManager,
      config.groups.resolveAuthority
        ? async () => (await GroupWiringOps.resolveGroupSession(host)).endorsementManager
        : undefined
    );
  }

  let groupFetcher: GroupFetcher | undefined;
  let groupKeySync: GroupKeySync | undefined;
  let groupReceiveEvaluator: GroupReceiveEvaluator | undefined;

  // Set up group secret params provider. Derives params from master key in store
  if (host.groupStore) {
    const store = host.groupStore;
    const isGroupBlocked = config.groups?.isGroupBlocked;
    // The fetcher's sync keeps the group server's denial errors, so it
    // calls the manager directly. syncGroup() wraps them for the caller.
    const fetcher = new GroupFetcher({
      store,
      sync: async (groupId) => (await host.groups).syncGroup(createGroupId(groupId)),
      ...(isGroupBlocked && {
        isBlocked: (groupId: string) => isGroupBlocked(createGroupId(groupId)),
      }),
      applyChange: async (groupId, revision, change) =>
        (await host.groups).applyCarriedGroupChange(groupId, revision, change),
      // The receive queue owns the content that waits on a group.
      hasBlockedContent: async (groupId) =>
        (await host._storage.receiveWorkUsage({ groupId })).items > 0,
      onFetched: (groupId) => host.receiveQueue.wake(groupId),
      runInBackground: (pass) => host.state.signalRelayWork.run(() => pass()),
      logger: host.logger,
    });
    groupFetcher = fetcher;
    // Each own device gets the key of each group in a GroupKeySync.
    const keySync = new GroupKeySync({
      storage: host._storage,
      store,
      ...(config.aci?.uuid && { localAci: config.aci.uuid }),
      ownDevices: () => host.cipher.localOwnSyncDevices(),
      send: (input, deviceIds, stopSignal) =>
        host.cipher.sendGroupKeySyncToLocalOtherDevices(input, deviceIds, stopSignal),
      runInBackground: (job) => host.state.signalRelayWork.run((work) => job(work.stopSignal)),
      logger: host.logger,
    });
    groupKeySync = keySync;
    host.cipher.setOwnDevicesFirstSeenListener((deviceIds) => {
      void keySync.devicesFirstSeen(deviceIds);
    });
    host.cipher.setGroupKeySyncReceiver(async ({ masterKey, revision }, sender) => {
      const groupId = bytesToHex(deriveGroupId(masterKey));
      await fetcher.admitSync(groupId, masterKey, revision);
      // The sender has the key, so this device does not send it back.
      await keySync.receivedFrom(groupId, sender);
    });
    groupReceiveEvaluator = createGroupReceiveEvaluator({
      store,
      fetcher,
      ownUserId: userId,
      localAci: config.aci?.uuid,
      resolveAcis: config.groups?.resolveAciBytesByUserIds,
      ...(isGroupBlocked && { isGroupBlocked }),
    });
    host.cipher.setGroupReceiveEvaluator(groupReceiveEvaluator);
    host.cipher.setGroupSecretParamsProvider(async (groupId: string) => {
      const masterKey = await store.getMasterKey(groupId);
      if (!masterKey) return null;
      return deriveGroupSecretParams(masterKey);
    });
    // Each send to a managed group carries its master key and the
    // revision of the verified state, as Signal's GroupContextV2.
    host.cipher.setGroupContextProvider(async (groupId: string) => {
      const masterKey = await store.getMasterKey(groupId);
      if (!masterKey) return null;
      const state = await store.getGroupState(groupId);
      return { masterKey, revision: state?.revision ?? 0 };
    });
  }

  const groupMembership = createGroupMembershipChecker(
    host.groupStore,
    config.groups?.resolveAciBytesByUserIds,
    host.contentRecoveryPolicy.isCurrentMember,
    groupFetcher
  );

  // Set up endorsement refresher for pre-send V2 sealed sender refresh.
  if (
    config?.groups?.endorsementManager &&
    host.groupStore &&
    host.signalProtocolRelay?.refreshGroupSendEndorsements &&
    host.groupManager
  ) {
    const groupConfig = config.groups;
    const groupStore = host.groupStore;
    const signalProtocolRelay = host.signalProtocolRelay;
    const selfUserId = host._userId;

    host.cipher.setEndorsementRefresher(async (groupId: string, memberUserIds: string[]) => {
      const { manager: groupManager, endorsementManager } =
        await GroupWiringOps.resolveGroupSession(host);
      if (!endorsementManager) return false;
      // 1. Build ZK authorization (credential presentation + group public params)
      const authorization = await groupManager.getAuthorization(groupId);

      // 2. Get group secret params for endorsement processing
      const masterKey = await groupStore.getMasterKey(groupId);
      if (!masterKey) return false;
      const secretParams = deriveGroupSecretParams(masterKey);

      // 3. Derive the protocol identifier, not the display identifier's UTF-8 bytes.
      const groupIdBytes = getGroupPublicParams(secretParams).groupId;

      // 4. Fetch fresh endorsements from server
      const { endorsements } = await signalProtocolRelay.refreshGroupSendEndorsements!(
        groupIdBytes,
        authorization
      );

      // 5. Get cached group state for member ordering (server order)
      const state = await groupStore.getGroupState(groupId);
      if (!state || state.members.length === 0) return false;

      // 6. Build ACI→userId mapping from known members + self.
      const allUserIds = [...memberUserIds, selfUserId];
      const aciHexToUserId = new Map<string, string>();
      const resolvedAciBytes = groupConfig.resolveAciBytesByUserIds
        ? await groupConfig.resolveAciBytesByUserIds(allUserIds)
        : new Map<string, Uint8Array>();
      for (const [uid, aciBytes] of resolvedAciBytes.entries()) {
        const hex = Array.from(aciBytes)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        aciHexToUserId.set(hex, uid);
      }

      // 7. Build parallel arrays in group-state member order
      const memberServiceIds: import('../../internal/protocol/zk/groups/uid-struct').ServiceId[] =
        [];
      const orderedUserIds: string[] = [];
      for (const member of state.members) {
        const hex = Array.from(member.aciBytes)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        const uid = aciHexToUserId.get(hex);
        if (!uid) continue; // Unknown member. Skip
        memberServiceIds.push({
          kind: SERVICE_ID_ACI,
          uuid: member.aciBytes,
        });
        orderedUserIds.push(uid);
      }

      const expiration = deserializeEndorsementsResponse(endorsements).expiration;
      const remaining = expiration - Math.floor(Date.now() / 1000);
      if (remaining < MIN_ENDORSEMENT_RESPONSE_LIFETIME_SECONDS) {
        host.logger.warn(
          'The Relay issued group send endorsements that expire too soon to accept',
          {
            category: 'E2EE',
            data: { groupId, expiration, remainingSeconds: remaining },
          }
        );
        return false;
      }

      // 8. Process and cache endorsements
      await endorsementManager.processAndCacheEndorsements(
        groupId,
        endorsements,
        memberServiceIds,
        orderedUserIds,
        selfUserId,
        secretParams
      );

      return true;
    });
  }

  return { groupFetcher, groupKeySync, groupReceiveEvaluator, groupMembership };
}
