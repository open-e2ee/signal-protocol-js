import { resumeHostedSignalProtocolClient } from './hosted-resume';
import { HostedSignalProtocolRelayAccountDeletionError, readHostedSignalProtocolRelayAccountDeletionPhase } from './hosted-account-deletion';
import { generateIdentityKeyPair, generateRegistrationId } from '../../keys';
import type { CompositeIdentityV1 } from '../../keys/types';
import { createCompositeIdentityV1 } from '../../keys/identity';
import type { SignalProtocolLocalStore } from '../../types';
import { createSignalProtocolClientWithStart, DefaultSignalProtocolClient } from '../client';
import type { HostedSignalProtocolRelayFirstSyncCallback } from '../core/first-sync-bundle';
import { readHostedStoreRecord } from './hosted-store-records';
import { hostedSignalProtocolRelayUrl, resolveHostedSignalProtocolRelayConnection } from './hosted-connection';
import { createClientFromHostedResult } from './hosted-client-composition';
import { deviceAuthenticationMetadataKey, getExistingDeviceAuthentication, getOrCreateDeviceAuthentication } from './provisioning/hosted-device-authentication';
import {
  assertHostedSignalProtocolRelayPrimaryDevice,
  bootstrapHostedSignalProtocolRelayTransport,
  linkHostedSignalProtocolRelayTransport,
  resumeHostedSignalProtocolRelayTransport,
  type HostedSignalProtocolRelayTransportResult,
} from './transport';
import { equalBytes } from './provisioning/hosted-registration-material';
import { rethrowDeviceLinkRefusal, watchHostedSignalProtocolRelayOwnDevices } from './provisioning/hosted-device-management';
import { HostedSignalProtocolRelayHttpError } from './hosted-http-error';
import { assertHostedSignalProtocolRelayProfileKeys, type HostedSignalProtocolRelayProfileKeys } from './hosted-profile-keys';
import { SignalProtocolGroupStateStore } from '../../internal/groups/sdk-store';
import {
  clearHostedDeviceLinkIntent,
  copyHostedDeviceLinkGroups,
  finishHostedDeviceLinkRollback,
  HostedSignalProtocolRelayDeviceLinkError,
  isHostedDeviceLinkRefusal,
  readHostedDeviceLinkMarker,
  refuseLinkedGroupState,
  writeHostedDeviceLinkMarker,
  type HostedDeviceLinkMarker,
} from './provisioning/hosted-device-link';
import type {
  GetIdentityAssertion,
  HostedSignalProtocolClientOptions,
  HostedSignalProtocolRelayBootstrapAdapter,
  HostedSignalProtocolRelayBootstrapRequest,
  HostedSignalProtocolRelayBootstrapResult,
  HostedSignalProtocolRelayDeviceAuthentication,
  HostedSignalProtocolRelayIdentityMigrationAction,
  HostedSignalProtocolRelayIdentityMigrationAdapter,
  HostedSignalProtocolRelayIdentityMigrationOptions,
  HostedSignalProtocolRelayIdentityMigrationRequest,
  HostedSignalProtocolRelayIdentityMigrationSnapshot,
  HostedSignalProtocolRelayIdentityMigrationState,
  HostedSignalProtocolRelayIdentityProgress,
  HostedSignalProtocolRelayIdentityProgressCallback,
  HostedSignalProtocolRelayManagedDeviceLinkAdapter,
  HostedSignalProtocolRelayManagedDeviceLinkOptions,
  HostedSignalProtocolRelayManagedDeviceLinkRequest,
  HostedSignalProtocolRelayManagedDeviceLinkResult,
  HostedSignalProtocolRelayRegistrationPreKey,
  HostedSignalProtocolRelayRegistrationPreKeys,
  IdentityAssertionAssurance,
  IdentityAssertionProviderRole,
  IdentityAssertionPurpose,
  IdentityAssertionRequest,
} from './hosted-types';
import {
  REGISTRATION_SNAPSHOT_METADATA_PREFIX,
  registrationSnapshotMetadataKey,
  withHostedBootstrapLock,
  getOrCreateRegistrationSnapshot,
  replaceRefusedRegistrationSnapshot,
  getOrCreateReregistrationSnapshot,
  assertOperationId,
  assertIdentityAssertion,
  type StoredIdentityKeyPair,
  type HostedRegistrationSnapshot,
} from './registration-snapshot';

export {
  pullHostedSignalProtocolRelayAfterWake,
  registerHostedSignalProtocolRelayPush,
  removeHostedSignalProtocolRelayPush,
} from './hosted-push';

export {
  HostedSignalProtocolRelayPresenceError,
  hostedSignalProtocolRelayPresence,
  hostedSignalProtocolRelayWakePresence,
} from './presence/hosted-presence';

export { hostedSignalProtocolRelayMemberIdentity } from './hosted-member-identity';

export type {
  HostedSignalProtocolRelayMemberIdentity,
  HostedSignalProtocolRelayMemberStatement,
  HostedSignalProtocolRelayMemberStatementOptions,
} from './hosted-member-identity';

export type {
  ExternalMemberIdentityMode,
  MemberIdentityEcho,
  MemberResolveResult,
} from '../../internal/identity/member-text';

export {
  HostedSignalProtocolRelayDeviceRevokedError,
  HostedSignalProtocolRelayDeviceUnknownError,
} from './hosted-device-standing';

export { HostedSignalProtocolRelayDeviceLinkError } from './provisioning/hosted-device-link';

export { HostedSignalProtocolRelayHttpError } from './hosted-http-error';

export { HostedSignalProtocolRelayUpgradeRequiredError } from '../signal-relay-wire/signal-relay-protocol';

export type {
  HostedSignalProtocolRelayPresence,
  HostedSignalProtocolRelayPresenceAccount,
  HostedSignalProtocolRelayPresenceApproximateLastSeen,
  HostedSignalProtocolRelayPresenceAudience,
  HostedSignalProtocolRelayPresenceErrorCode,
  HostedSignalProtocolRelayPresenceLastSeenPolicy,
  HostedSignalProtocolRelayPresenceMode,
  HostedSignalProtocolRelayPresencePolicy,
  HostedSignalProtocolRelayPresenceSetting,
  HostedSignalProtocolRelayPresenceStatus,
  HostedSignalProtocolRelayPresenceVisibility,
  HostedSignalProtocolRelayWakePresence,
} from './presence/hosted-presence';

export type { HostedSignalProtocolRelayProfileKeys } from './hosted-profile-keys';

export {
  hostedSignalProtocolRelayDeviceOwnedIdentity,
  hostedSignalProtocolRelaySandboxIdentity,
} from './provisioning/hosted-sandbox-identity';

export type {
  HostedSignalProtocolRelayPushPlatform,
  HostedSignalProtocolRelayPushProfile,
  HostedSignalProtocolRelayPushRegistration,
  HostedSignalProtocolRelayTokenPushRegistration,
  HostedSignalProtocolRelayWakeClient,
  HostedSignalProtocolRelayWakeOptions,
  HostedSignalProtocolRelayWakeResult,
  HostedSignalProtocolRelayWebPushRegistration,
} from './hosted-push';


export type {
  GetIdentityAssertion,
  HostedSignalProtocolClientOptions,
  HostedSignalProtocolRelayBootstrapAdapter,
  HostedSignalProtocolRelayBootstrapRequest,
  HostedSignalProtocolRelayBootstrapResult,
  HostedSignalProtocolRelayDeviceAuthentication,
  HostedSignalProtocolRelayIdentityMigrationAction,
  HostedSignalProtocolRelayIdentityMigrationAdapter,
  HostedSignalProtocolRelayIdentityMigrationOptions,
  HostedSignalProtocolRelayIdentityMigrationRequest,
  HostedSignalProtocolRelayIdentityMigrationSnapshot,
  HostedSignalProtocolRelayIdentityMigrationState,
  HostedSignalProtocolRelayIdentityProgress,
  HostedSignalProtocolRelayIdentityProgressCallback,
  HostedSignalProtocolRelayManagedDeviceLinkAdapter,
  HostedSignalProtocolRelayManagedDeviceLinkOptions,
  HostedSignalProtocolRelayManagedDeviceLinkRequest,
  HostedSignalProtocolRelayManagedDeviceLinkResult,
  HostedSignalProtocolRelayRegistrationPreKey,
  HostedSignalProtocolRelayRegistrationPreKeys,
  IdentityAssertionAssurance,
  IdentityAssertionProviderRole,
  IdentityAssertionPurpose,
  IdentityAssertionRequest,
};


/**
 * @internal The client factory of a hosted start. It binds the first-sync
 * callback before the first receive of the client.
 */
export function createHostedClientWithFirstSync(
  onFirstSync: HostedSignalProtocolRelayFirstSyncCallback | undefined,
): typeof DefaultSignalProtocolClient.create {
  return (userId, config) =>
    createSignalProtocolClientWithStart(userId, config, {
      ...(onFirstSync && { firstSync: onFirstSync }),
    });
}


/**
 * Advance one hosted provider-migration transition without accepting an account ID.
 *
 * The application supplies provider assertions through the same purpose-aware
 * callback used by hosted bootstrap. The transport owns device-token storage
 * and the HTTP representation.
 *
 * OpenE2EE Signal Protocol Relay currently exposes no customer-invoked identity
 * migration on in-use environments, and this helper does not convert a
 * device-owned Sandbox environment to custom-token or native-provider identity.
 * To change an in-use Sandbox identity source, reset Sandbox or create a new
 * Relay project and select the target identity profile before the first device
 * registers.
 */
export async function advanceHostedSignalProtocolRelayIdentityMigration(
  options: HostedSignalProtocolRelayIdentityMigrationOptions,
): Promise<HostedSignalProtocolRelayIdentityMigrationSnapshot> {
  const connection = await resolveHostedSignalProtocolRelayConnection(
    hostedSignalProtocolRelayUrl(options),
  );
  const { protocolEndpoint, publishableKey } = connection;
  const operationId = assertOperationId(options.operationId);
  if (
    options.action === 'prepare' &&
    (!Number.isSafeInteger(options.manifestVersion) ||
      options.manifestVersion! < 1)
  ) {
    throw new Error('Signal Protocol Relay migration manifest version is invalid');
  }
  if (
    options.action === 'prepare' &&
    options.authorization.kind === 'assertion' &&
    options.authorization.providerRole !== 'source'
  ) {
    throw new Error(
      'Signal Protocol Relay migration prepare requires source-provider authorization',
    );
  }
  const requestAssertion = async (
    providerRole: IdentityAssertionProviderRole,
  ): Promise<string> => {
    options.onProgress?.({
      operation: 'migration',
      action: options.action,
      phase: 'requesting-assertion',
      providerRole,
    });
    return assertIdentityAssertion(
      await options.getIdentityAssertion({
        purpose: 'refresh',
        environment: connection.environment,
        publishableKey,
        migration: { action: options.action, providerRole },
      }),
    );
  };

  const authorization =
    options.authorization.kind === 'active-device'
      ? {
          kind: 'active-device' as const,
          deviceAuthentication: await getExistingDeviceAuthentication(
            options.authorization.storage,
            publishableKey,
          ),
        }
      : {
          kind: 'assertion' as const,
          assertion: await requestAssertion(options.authorization.providerRole),
        };
  const targetAssertion =
    options.action === 'prepare' ? await requestAssertion('target') : undefined;

  options.onProgress?.({
    operation: 'migration',
    action: options.action,
    phase: 'submitting',
  });
  const snapshot = await options.adapter.migrate({
    action: options.action,
    protocolEndpoint,
    publishableKey,
    operationId,
    ...(options.manifestVersion === undefined
      ? {}
      : { manifestVersion: options.manifestVersion }),
    authorization,
    ...(targetAssertion === undefined ? {} : { targetAssertion }),
  });
  if (
    snapshot.accountPreserved !== true ||
    snapshot.collision !== false ||
    snapshot.operationId !== operationId
  ) {
    throw new Error('Signal Protocol Relay returned an invalid migration snapshot');
  }
  options.onProgress?.({
    operation: 'migration',
    action: options.action,
    phase: 'complete',
    state: snapshot.state,
  });
  return snapshot;
}


/**
 * Chooses the registration IDs of a link that has no marker.
 *
 * A registration snapshot under the stored ID shows a link that an earlier
 * release began, so that link keeps its stored ID and its operation ID. Else
 * a device-authentication key in the linked store refuses the link, because
 * the Relay refuses a key that a device already holds. Else the ACI record
 * gets a fresh ID that differs from the active device's ID. A held PNI record
 * always gets its own fresh ID.
 */
async function chooseLinkRegistration(
  storage: SignalProtocolLocalStore,
  publishableKey: string,
  signalIdentity: CompositeIdentityV1,
  identity: StoredIdentityKeyPair,
  activeIdentity: StoredIdentityKeyPair,
): Promise<HostedDeviceLinkMarker> {
  const snapshotKey = await registrationSnapshotMetadataKey(
    REGISTRATION_SNAPSHOT_METADATA_PREFIX,
    publishableKey,
    signalIdentity,
    identity.registrationId,
  );
  let registrationId: number;
  if (await readHostedStoreRecord(storage, snapshotKey)) {
    registrationId = identity.registrationId;
  } else {
    if (
      await readHostedStoreRecord(
        storage,
        await deviceAuthenticationMetadataKey(publishableKey),
      )
    ) {
      throw new HostedSignalProtocolRelayDeviceLinkError(
        'Signal Protocol Relay linked device store already holds a device key',
      );
    }
    do {
      registrationId = await generateRegistrationId();
    } while (registrationId === activeIdentity.registrationId);
  }
  if (!(await storage.getIdentityKey('pni'))) {
    return { version: 1, phase: 'copying', registrationId, intent: [] };
  }
  let pniRegistrationId: number;
  do {
    pniRegistrationId = await generateRegistrationId();
  } while (pniRegistrationId === registrationId);
  return {
    version: 1,
    phase: 'copying',
    registrationId,
    pniRegistrationId,
    intent: [],
  };
}


/** Writes the marker IDs into the identity records of the linked store. */
async function storeLinkedIdentityRegistration(
  storage: SignalProtocolLocalStore,
  identity: StoredIdentityKeyPair,
  marker: HostedDeviceLinkMarker,
): Promise<void> {
  await storage.storeIdentityKey(
    { ...identity, registrationId: marker.registrationId },
    'aci',
  );
  await storage.setLocalRegistrationId(marker.registrationId, 'aci');
  if (marker.pniRegistrationId === undefined) return;
  const pni = await storage.getIdentityKey('pni');
  if (!pni) return;
  await storage.storeIdentityKey(
    { ...pni, registrationId: marker.pniRegistrationId },
    'pni',
  );
  await storage.setLocalRegistrationId(marker.pniRegistrationId, 'pni');
}


/**
 * Bind a linked-device store to the Relay-authoritative account.
 *
 * The linked store must already contain the account identity. The application
 * puts it there by device transfer or by a channel that the application owns.
 * Omit `hosted.adapter` to use the authenticated Signal Protocol Relay transport.
 * An explicit adapter retains application-owned transport composition.
 *
 * Only device 1, the primary device, can link a device. `activeDeviceStorage`
 * is the store of the primary device. Without `hosted.adapter`, the call reads
 * the stored Relay session of `activeDeviceStorage`. When that session is not
 * device 1, the call throws before it writes to a store or sends the link
 * request.
 * The Relay refuses a link that another device authorizes with `NOT_PRIMARY`,
 * and the call then rolls the link back and throws the same error. A custom
 * adapter throws `HostedSignalProtocolRelayHttpError` with the code
 * `NOT_PRIMARY` for that refusal.
 *
 * The call reads both stores in the calling process. It signs the link
 * challenge with the device-authentication private key from
 * `activeDeviceStorage` and with the one from the linked store. Thus the
 * process that calls it must hold the active device's store. The adapter gets
 * the public identity, fresh linked-device prekey material, and two challenge
 * signers. It gets no private key.
 *
 * The call copies the master key of each group that `activeGroupStore` lists
 * into the linked device's group store: `groups.store`, or the SDK group store
 * on the linked store. The copy runs in the calling process, so the link sends
 * no master key through the Relay. It runs with no `groups` option too, and a
 * later client with `groups` fetches each copied group. A group record that an
 * earlier release wrote, and that the active device has not read since, is not
 * listed and is not copied. Read each group once on the active device before
 * the link to copy it. A linked group store that lists a group that the link
 * did not write is refused with `HostedSignalProtocolRelayDeviceLinkError` before any write.
 * The copied keys live in the linked device's group store. The SDK does not
 * move them again. A later move of that store is the application's store move.
 *
 * The linked device gets its own registration ID. The call writes it into the
 * linked store's identity records before it registers, and a held PNI record
 * gets a separate one. A link that an earlier release began keeps its stored
 * registration ID. A linked store that holds a device-authentication key with
 * no registration of this link is refused with `HostedSignalProtocolRelayDeviceLinkError`
 * before any write.
 *
 * The linked store keeps the state of the link. Call again with the same
 * stores after any failure: the call sends the same registration, so the
 * Relay answers with the same device. The call stops the client and rejects
 * when the client's first sync fails, and the next call resumes the link.
 *
 * When the Relay refuses the link with `KEY_PROOF_INVALID`, `CONFLICT`, or
 * `NOT_PRIMARY`, and the refusal is not retryable, no device holds the link. The call then
 * removes the link state and the copied groups, and rethrows. It keeps the
 * identity records and the registration, so the next call sends the same
 * registration ID. Every other error keeps the link state and the copied
 * groups. A completed link is never rolled back. A custom
 * adapter throws `HostedSignalProtocolRelayHttpError` with the Relay's `code` and
 * `retryable` when the Relay refuses the link, so that the call can roll the
 * link back.
 *
 * @throws HostedSignalProtocolRelayDeviceProvisioningError `NOT_PRIMARY` when
 * the device of `activeDeviceStorage` is not device 1.
 */
export async function linkHostedSignalProtocolRelayDevice(
  options: HostedSignalProtocolRelayManagedDeviceLinkOptions,
): Promise<DefaultSignalProtocolClient> {
  const {
    adapters,
    activeDeviceStorage,
    activeGroupStore = new SignalProtocolGroupStateStore(activeDeviceStorage),
    hosted,
    ...clientOptions
  } = options;
  const storage = adapters.storage;
  const connection = await resolveHostedSignalProtocolRelayConnection(
    hostedSignalProtocolRelayUrl(hosted),
  );
  const { protocolEndpoint, publishableKey } = connection;
  // A custom adapter keeps the active session, so the SDK cannot read the
  // device ID. The Relay then refuses the link with NOT_PRIMARY.
  if (hosted.adapter === undefined) {
    await assertHostedSignalProtocolRelayPrimaryDevice(connection, activeDeviceStorage);
  }
  hosted.onProgress?.({
    operation: 'device-link',
    phase: 'preparing-linked-device',
  });
  const [identity, activeIdentity] = await Promise.all([
    storage.getIdentityKey('aci'),
    activeDeviceStorage.getIdentityKey('aci'),
  ]);
  if (!identity) {
    throw new Error(
      'Signal Protocol Relay linked device requires a provisioned ACI identity',
    );
  }
  if (
    !activeIdentity ||
    activeIdentity.dhKey.publicKey !== identity.dhKey.publicKey ||
    activeIdentity.signingKey.publicKey !== identity.signingKey.publicKey
  ) {
    throw new Error(
      'Signal Protocol Relay linked device identity does not match the active account',
    );
  }
  const groupStore =
    clientOptions.groups?.store ?? new SignalProtocolGroupStateStore(storage);
  const signalIdentity = createCompositeIdentityV1(identity);
  let marker = await readHostedDeviceLinkMarker(storage);
  if (marker?.phase === 'rolling-back') {
    await finishHostedDeviceLinkRollback(storage, groupStore, marker);
    marker = null;
  }
  if (marker === null || marker.phase === 'copying') {
    await refuseLinkedGroupState(groupStore, marker);
    if (marker === null) {
      marker = await chooseLinkRegistration(
        storage,
        publishableKey,
        signalIdentity,
        identity,
        activeIdentity,
      );
    } else {
      // A restart clears every group of the earlier intent before it writes
      // the new intent, so the marker always names each linked group record.
      await clearHostedDeviceLinkIntent(groupStore, marker.intent);
    }
    marker = {
      ...marker,
      intent: await activeGroupStore.listGroupReceiveRecords(),
    };
    await writeHostedDeviceLinkMarker(storage, marker);
    await storeLinkedIdentityRegistration(storage, identity, marker);
    hosted.onProgress?.({ operation: 'device-link', phase: 'copying' });
    await copyHostedDeviceLinkGroups(activeGroupStore, groupStore, marker.intent);
  }
  const { registrationId } = marker;
  const { operationId, registrationPreKeys } =
    await getOrCreateRegistrationSnapshot(
      storage,
      publishableKey,
      signalIdentity,
      registrationId,
      { ...identity, registrationId },
    );
  const [activeDeviceAuthentication, newDeviceAuthentication] =
    await Promise.all([
      getExistingDeviceAuthentication(activeDeviceStorage, publishableKey),
      getOrCreateDeviceAuthentication(storage, publishableKey),
    ]);
  if (
    equalBytes(
      activeDeviceAuthentication.publicKey,
      newDeviceAuthentication.publicKey,
    )
  ) {
    throw new Error('Signal Protocol Relay device link requires a new device key');
  }

  if (marker.phase !== 'complete') {
    marker = { ...marker, phase: 'registering' };
    await writeHostedDeviceLinkMarker(storage, marker);
  }
  hosted.onProgress?.({ operation: 'device-link', phase: 'submitting' });
  let result: HostedSignalProtocolRelayManagedDeviceLinkResult;
  let transportResult: HostedSignalProtocolRelayTransportResult | undefined;
  try {
    const request: HostedSignalProtocolRelayManagedDeviceLinkRequest = {
      protocolEndpoint,
      publishableKey,
      signalIdentity,
      registrationId,
      operationId,
      registrationPreKeys,
      activeDeviceAuthentication,
      newDeviceAuthentication,
    };
    if (hosted.adapter !== undefined) result = await hosted.adapter.linkDevice(request);
    else {
      const linked = await linkHostedSignalProtocolRelayTransport({ connection, activeStorage: activeDeviceStorage, storage, request });
      result = linked;
      transportResult = linked;
    }
  } catch (error) {
    if (marker.phase !== 'complete' && isHostedDeviceLinkRefusal(error)) {
      marker = { ...marker, phase: 'rolling-back' };
      await writeHostedDeviceLinkMarker(storage, marker);
      await finishHostedDeviceLinkRollback(storage, groupStore, marker);
    }
    if (error instanceof HostedSignalProtocolRelayHttpError && error.code === 'NOT_PRIMARY') {
      rethrowDeviceLinkRefusal(error, 'SIGNAL_RELAY_UNSUPPORTED');
    }
    throw error;
  }
  if (
    result.accountPreserved !== true ||
    result.protocolStateCopied !== false
  ) {
    throw new Error('Signal Protocol Relay returned an invalid managed device link');
  }
  const client = await createClientFromHostedResult(
    result,
    connection,
    adapters,
    clientOptions,
    hosted.sealedSenderAccessMode,
    transportResult === undefined ? undefined : adapters.remoteObjectStore ?? transportResult.remoteObjectStore,
    transportResult?.transport,
  );
  if (client.syncStatus === 'failed') {
    await client.stop();
    throw new Error('OpenE2EE Signal Protocol Relay initial synchronization failed');
  }
  if (marker.phase !== 'complete') {
    await writeHostedDeviceLinkMarker(storage, {
      ...marker,
      phase: 'complete',
    });
  }
  hosted.onProgress?.({
    operation: 'device-link',
    phase: 'complete',
    deviceId: result.deviceId,
  });
  return client;
}


/**
 * Create a Signal Protocol Relay client without accepting a caller-supplied account or device ID.
 *
 * The Relay verifies the assertion and device proof, then returns the canonical
 * account, registered device, scope, and authenticated transport used by the client.
 *
 * In a Sandbox environment, {@link hostedSignalProtocolRelaySandboxIdentity} supplies the
 * assertion. The Sandbox helper cannot serve Production. A Production project
 * in device-owned identity mode uses {@link hostedSignalProtocolRelayDeviceOwnedIdentity}. A
 * Production project in application-bound mode needs an application callback
 * that returns an assertion from your backend. Recovery and provider migration
 * need an identity provider that authenticates the user.
 *
 * @example
 * ```ts
 * const storage = inMemoryStore();
 * const client = await createHostedSignalProtocolClient({
 *   adapters: { storage },
 *   hosted: {
 *     getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(storage),
 *     relayUrl: process.env.OPEN_E2EE_SIGNAL_RELAY_URL!,
 *   },
 * });
 * ```
 */
export async function createHostedSignalProtocolClient(
  options: HostedSignalProtocolClientOptions,
): Promise<DefaultSignalProtocolClient> {
  const { adapters, hosted, ...clientOptions } = options;
  if (hosted.profileKeys !== undefined) assertHostedSignalProtocolRelayProfileKeys(hosted.profileKeys);
  const storage = adapters.storage;
  const reregister = hosted.assertionPurpose === 'reregister';
  // A re-registration keeps this device's keys, so it never makes new ones.
  if (reregister && !(await storage.getIdentityKey('aci'))) {
    throw new Error(
      'Signal Protocol Relay re-registration requires the stored identity',
    );
  }
  const connection = await resolveHostedSignalProtocolRelayConnection(
    hostedSignalProtocolRelayUrl(hosted),
  );
  const { publishableKey } = connection;
  const operation =
    hosted.assertionPurpose === 'recover' ? 'recovery' : 'bootstrap';
  const bootstrapOutcome = await withHostedBootstrapLock(storage, async () => {
    const deletion = await readHostedSignalProtocolRelayAccountDeletionPhase(storage, connection);
    if (deletion === 'submitted') throw new HostedSignalProtocolRelayAccountDeletionError('DELETION_ALREADY_REQUESTED');
    if (deletion === 'preflight') {
      // An unsent deletion binds the store to its account. Only a strict resume of that account starts.
      if (hosted.assertionPurpose === 'recover' || reregister || adapters.protocolManager !== undefined) {
        throw new HostedSignalProtocolRelayAccountDeletionError('DELETION_PREFLIGHT_PENDING');
      }
      return { mode: 'preflight-resume' as const };
    }
    let identity = await storage.getIdentityKey('aci');
    if (!identity && reregister) {
      throw new Error(
        'Signal Protocol Relay re-registration requires the stored identity',
      );
    }
    hosted.onProgress?.({ operation, phase: 'preparing-local-state' });

    if (!identity) {
      identity = await generateIdentityKeyPair();
      await storage.storeIdentityKey(identity, 'aci');
    }
    const deviceAuthentication = reregister
      ? await getExistingDeviceAuthentication(storage, publishableKey)
      : await getOrCreateDeviceAuthentication(storage, publishableKey);
    const resumed = hosted.assertionPurpose === 'recover' || reregister
      ? undefined
      : await resumeHostedSignalProtocolRelayTransport({
          connection,
          deviceAuthentication,
          storage,
        });
    if (resumed !== undefined) {
      return { mode: 'ready' as const, result: resumed };
    }
    const signalIdentity = createCompositeIdentityV1(identity);
    const snapshot: HostedRegistrationSnapshot & {
      promote?(): Promise<void>;
    } = reregister
      ? await getOrCreateReregistrationSnapshot(
          storage,
          publishableKey,
          signalIdentity,
          identity.registrationId,
          identity,
        )
      : await getOrCreateRegistrationSnapshot(
          storage,
          publishableKey,
          signalIdentity,
          identity.registrationId,
          identity,
        );
    const { operationId, registrationPreKeys } = snapshot;
    const assertionPurpose =
      hosted.assertionPurpose === 'recover' ? 'recover' : 'register';
    hosted.onProgress?.({ operation, phase: 'requesting-assertion' });
    const assertion = await hosted.getIdentityAssertion({
      purpose: assertionPurpose,
      assurance: hosted.assurance,
      environment: connection.environment,
      publishableKey,
    });
    assertIdentityAssertion(assertion);

    hosted.onProgress?.({ operation, phase: 'submitting' });
    const result = await bootstrapHostedSignalProtocolRelayTransport({
      connection,
      storage,
      assertion,
      assertionPurpose,
      signalIdentity,
      registrationId: identity.registrationId,
      operationId,
      registrationPreKeys,
      deviceAuthentication,
    }).catch(async (error: unknown) => {
      // A RECOVERY_FENCED refusal that is not retryable refuses this operation ID for good. The
      // next call registers the same identity and device key under a new ID. This call sends nothing more.
      if (!reregister && assertionPurpose === 'register' && error instanceof HostedSignalProtocolRelayHttpError
        && error.code === 'RECOVERY_FENCED' && !error.retryable) {
        await replaceRefusedRegistrationSnapshot(storage, publishableKey, signalIdentity, identity);
      }
      throw error;
    });
    await snapshot.promote?.();
    return { mode: 'ready' as const, result };
  });

  if (bootstrapOutcome.mode === 'preflight-resume') {
    const { getIdentityAssertion, assertionPurpose, assurance, onProgress, ...resumeHosted } = hosted;
    const { protocolManager, ...resumeAdapters } = adapters;
    return resumeHostedSignalProtocolClient({
      ...clientOptions,
      adapters: resumeAdapters,
      hosted: {
        ...resumeHosted,
        // The create events of an ordinary resume. A resume phase without a create event emits nothing.
        onProgress: ({ phase }) => {
          if (phase === 'reading-local-state') onProgress?.({ operation: 'bootstrap', phase: 'preparing-local-state' });
          if (phase === 'complete') onProgress?.({ operation: 'bootstrap', phase: 'complete' });
        },
      },
    });
  }
  const { result } = bootstrapOutcome;
  const client = await createClientFromHostedResult(
    result,
    connection,
    adapters,
    clientOptions,
    hosted.sealedSenderAccessMode,
    result.remoteObjectStore,
    result.transport,
    hosted.profileKeys,
    createHostedClientWithFirstSync(hosted.onFirstSync),
  );
  if (client.syncStatus === 'failed') {
    await client.stop();
    throw new Error('OpenE2EE Signal Protocol Relay initial synchronization failed');
  }
  await watchHostedSignalProtocolRelayOwnDevices(client, hosted.onOwnDevicesChanged);
  hosted.onProgress?.({ operation, phase: 'complete' });
  return client;
}

