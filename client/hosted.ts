import { resumeHostedSignalProtocolClient } from './hosted-resume';
import {
  HostedSignalProtocolRelayAccountDeletionError,
  readHostedSignalProtocolRelayAccountDeletionPhase,
} from './hosted-account-deletion';
import {
  generateEcOneTimePreKeys,
  generateEcSignedPreKey,
  generateIdentityKeyPair,
  generateKemOneTimePreKeys,
  generateKyberLastResortPreKey,
  generateRegistrationId,
} from '../keys';
import type { CompositeIdentityV1 } from '../keys/types';
import type { PublicKey, Signature } from '../keys/branded';
import { createCompositeIdentityV1 } from '../keys/identity';
import {
  PREKEY_ALGORITHM_X25519,
  verifyMlKem1024PreKey,
  verifyPreKeySignature,
} from '../keys/prekey-signature';
import { createKeyedLocks, withKeyedLock } from '../utils/keyed-lock';
import { originLockScope, withOriginLock } from '../utils/origin-lock';
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  sha256,
  stringToBytes,
} from '../internal/crypto';
import type { SignalProtocolRelayServer } from '../remote/signal-relay/types';
import type { SignalProtocolLocalStore, Base64 } from '../types';
import { createSignalProtocolClientWithStart, DefaultSignalProtocolClient } from './client';
import type { HostedSignalProtocolRelayFirstSyncCallback } from './first-sync-bundle';
import { nextOneTimePreKeyId } from './one-time-prekey-refill';
import {
  deleteHostedStoreRecord,
  hostedStoreRecordKey,
  readHostedStoreRecord,
  writeHostedStoreRecord,
  type HostedStoreRecordKey,
  type HostedStoreRecordPrefix,
} from './hosted-store-records';
import type { SignalProtocolClientCompositionOptions } from './compose';
import type { SealedSenderAccessMode } from './config';
import {
  hostedSignalProtocolRelayUrl,
  resolveHostedSignalProtocolRelayConnection,
} from './hosted-connection';
import { createClientFromHostedResult } from './hosted-client-composition';
import {
  deviceAuthenticationMetadataKey,
  getExistingDeviceAuthentication,
  getOrCreateDeviceAuthentication,
} from './hosted-device-authentication';
import {
  assertHostedSignalProtocolRelayPrimaryDevice,
  bootstrapHostedSignalProtocolRelayTransport,
  linkHostedSignalProtocolRelayTransport,
  resumeHostedSignalProtocolRelayTransport,
  type HostedSignalProtocolRelayTransportResult,
} from './hosted-transport';
import { equalBytes, lengthPrefixed } from './hosted-registration-material';
import { rethrowDeviceLinkRefusal, watchHostedSignalProtocolRelayOwnDevices, type HostedSignalProtocolRelayOwnDevicesChangedCallback } from './hosted-device-management';
import { HostedSignalProtocolRelayHttpError } from './hosted-http-error';
import {
  assertHostedSignalProtocolRelayProfileKeys,
  type HostedSignalProtocolRelayProfileKeys,
} from './hosted-profile-keys';
import {
  type HostedGroupOptions,
} from './hosted-group-authority';
import { SignalProtocolGroupStateStore } from '../internal/groups/sdk-store';
import type { GroupStateStore } from '../internal/groups/manager';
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
} from './hosted-device-link';

export {
  pullHostedSignalProtocolRelayAfterWake,
  registerHostedSignalProtocolRelayPush,
  removeHostedSignalProtocolRelayPush,
} from './hosted-push';
export {
  HostedSignalProtocolRelayPresenceError,
  hostedSignalProtocolRelayPresence,
  hostedSignalProtocolRelayWakePresence,
} from './hosted-presence';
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
} from '../internal/identity/member-text';
export {
  HostedSignalProtocolRelayDeviceRevokedError,
  HostedSignalProtocolRelayDeviceUnknownError,
} from './hosted-device-standing';
export { HostedSignalProtocolRelayDeviceLinkError } from './hosted-device-link';
export { HostedSignalProtocolRelayHttpError } from './hosted-http-error';
export { HostedSignalProtocolRelayUpgradeRequiredError } from './signal-relay-protocol';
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
} from './hosted-presence';
export type { HostedSignalProtocolRelayProfileKeys } from './hosted-profile-keys';
export {
  hostedSignalProtocolRelayDeviceOwnedIdentity,
  hostedSignalProtocolRelaySandboxIdentity,
} from './hosted-sandbox-identity';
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

const REGISTRATION_SNAPSHOT_METADATA_PREFIX: HostedStoreRecordPrefix = {
  current: 'signalRelay.registrationSnapshot.v2:',
  earlier: 'hostedRelay.registrationSnapshot.v1:',
};
/** The pending snapshot of a re-registration that the Relay has not confirmed. */
const REREGISTRATION_SNAPSHOT_METADATA_PREFIX: HostedStoreRecordPrefix = {
  current: 'signalRelay.reregistrationSnapshot.v2:',
  earlier: 'hostedRelay.reregistrationSnapshot.v1:',
};
const HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT = 10;

/** Why the Signal Protocol Relay needs a fresh identity assertion. */
export type IdentityAssertionPurpose = 'register' | 'refresh' | 'recover';

/** Assurance requested from the application's identity provider. */
export type IdentityAssertionAssurance = 'normal' | 'recent' | 'step-up';

/** Provider role requested while an identity migration is in progress. */
export type IdentityAssertionProviderRole = 'source' | 'target';

/** Additional context for a purpose-aware assertion request. */
export interface IdentityAssertionRequest {
  readonly purpose: IdentityAssertionPurpose;
  readonly assurance?: IdentityAssertionAssurance;
  /** The environment kind of the Relay connection in `relayUrl`. */
  readonly environment: 'sandbox' | 'production';
  /** The publishable key in `relayUrl`. It identifies one Relay environment. */
  readonly publishableKey: string;
  readonly migration?: {
    readonly action: HostedSignalProtocolRelayIdentityMigrationAction;
    readonly providerRole: IdentityAssertionProviderRole;
  };
}

/** Stable application callback for a signed identity-provider assertion. */
export type GetIdentityAssertion = (
  request: IdentityAssertionRequest,
) => Promise<string>;

/** Hosted identity operation progress suitable for application UI. */
export type HostedSignalProtocolRelayIdentityProgress =
  | {
      readonly operation: 'bootstrap' | 'recovery';
      readonly phase:
        | 'preparing-local-state'
        | 'requesting-assertion'
        | 'submitting'
        | 'complete';
    }
  | {
      readonly operation: 'migration';
      readonly action: HostedSignalProtocolRelayIdentityMigrationAction;
      readonly phase: 'requesting-assertion' | 'submitting' | 'complete';
      readonly providerRole?: IdentityAssertionProviderRole;
      readonly state?: HostedSignalProtocolRelayIdentityMigrationState;
    }
  | {
      readonly operation: 'device-link';
      readonly phase:
        | 'preparing-linked-device'
        | 'copying'
        | 'submitting'
        | 'complete';
      readonly deviceId?: number;
    };

/** Receives typed progress without receiving assertions or private key material. */
export type HostedSignalProtocolRelayIdentityProgressCallback = (
  progress: HostedSignalProtocolRelayIdentityProgress,
) => void;

/**
 * A device proof signer whose private key never leaves the SDK-owned local store.
 *
 * Each proof signs the label of Relay protocol version 3.
 */
export interface HostedSignalProtocolRelayDeviceAuthentication {
  readonly publicKey: Uint8Array;
  /**
   * Sign a Relay challenge with domain separation and publishable-key binding.
   * The adapter verifies `label || publishableKey || 0x00 || challenge`.
   */
  signChallenge(challenge: Uint8Array): Promise<Uint8Array>;
  /** Sign the canonical certificate request with the SDK-owned device key. */
  signCertificateRequest(tokenId: string, nonce: string): Promise<Uint8Array>;
}

/** Public prekey material sent during one atomic Signal Protocol Relay registration. */
export interface HostedSignalProtocolRelayRegistrationPreKey {
  readonly algorithm: 'ec-x25519' | 'kem-ml-kem-1024';
  readonly keyId: number;
  readonly publicKey: Uint8Array;
  readonly signature?: Uint8Array;
}

/** Complete EC/PQ inventory bound to the hosted device registration. */
export interface HostedSignalProtocolRelayRegistrationPreKeys {
  readonly oneTimePreKeys: readonly HostedSignalProtocolRelayRegistrationPreKey[];
  readonly signedPreKeys: readonly HostedSignalProtocolRelayRegistrationPreKey[];
}

/** Request passed to a Signal Protocol Relay bootstrap transport. */
export interface HostedSignalProtocolRelayBootstrapRequest {
  readonly protocolEndpoint: string;
  readonly publishableKey: string;
  readonly assertion: string;
  readonly assertionPurpose: IdentityAssertionPurpose;
  readonly signalIdentity: CompositeIdentityV1;
  readonly registrationId: number;
  /** Stable for exact retries and changes when the public registration material changes. */
  readonly operationId: string;
  readonly registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
  readonly deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
}

/** Canonical identity and authenticated Relay returned by hosted bootstrap. */
export interface HostedSignalProtocolRelayBootstrapResult {
  readonly canonicalAccountId: string;
  readonly deviceId: number;
  readonly relayScopeId: Uint8Array;
  readonly relay: SignalProtocolRelayServer;
}

export type HostedSignalProtocolRelayIdentityMigrationAction =
  'prepare' | 'inspect' | 'cutover' | 'rollback' | 'finalize';

export type HostedSignalProtocolRelayIdentityMigrationState =
  'abandoned' | 'prepared' | 'cutover' | 'rolled-back' | 'finalized';

export interface HostedSignalProtocolRelayIdentityMigrationSnapshot {
  readonly accountPreserved: true;
  readonly collision: false;
  readonly expiresAt: number;
  readonly manifestVersion: number;
  readonly operationId: string;
  readonly primaryProvider: IdentityAssertionProviderRole;
  readonly proof: 'active-device' | 'dual-assertion';
  readonly rollbackDeadline?: number;
  readonly state: HostedSignalProtocolRelayIdentityMigrationState;
}

export interface HostedSignalProtocolRelayIdentityMigrationRequest {
  readonly action: HostedSignalProtocolRelayIdentityMigrationAction;
  readonly protocolEndpoint: string;
  readonly publishableKey: string;
  readonly operationId: string;
  readonly manifestVersion?: number;
  readonly authorization:
    | {
        readonly kind: 'active-device';
        readonly deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
      }
    | {
        readonly kind: 'assertion';
        readonly assertion: string;
      };
  readonly targetAssertion?: string;
}

export interface HostedSignalProtocolRelayManagedDeviceLinkRequest {
  readonly protocolEndpoint: string;
  readonly publishableKey: string;
  readonly signalIdentity: CompositeIdentityV1;
  readonly registrationId: number;
  readonly operationId: string;
  readonly registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
  readonly activeDeviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
  readonly newDeviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
}

export interface HostedSignalProtocolRelayManagedDeviceLinkResult extends HostedSignalProtocolRelayBootstrapResult {
  readonly accountPreserved: true;
  readonly protocolStateCopied: false;
}

/**
 * SDK or integration-owned Signal Protocol Relay transport.
 *
 * Signal Protocol Relay certificate roots are compiled into the SDK and selected by the
 * exact connection origin. The adapter cannot supply or replace hosted trust.
 *
 * The adapter has no `certificateTrust` property. Trust that the caller
 * supplies would weaken the managed trust boundary. Self-hosted trust stays in
 * its separate explicit configuration.
 */
export interface HostedSignalProtocolRelayBootstrapAdapter {
  bootstrap(
    request: HostedSignalProtocolRelayBootstrapRequest,
  ): Promise<HostedSignalProtocolRelayBootstrapResult>;
}

/** Transport boundary for the Signal Protocol Relay identity-migration state machine. */
export interface HostedSignalProtocolRelayIdentityMigrationAdapter {
  migrate(
    request: HostedSignalProtocolRelayIdentityMigrationRequest,
  ): Promise<HostedSignalProtocolRelayIdentityMigrationSnapshot>;
}

/** Transport boundary for canonical managed device linking. */
export interface HostedSignalProtocolRelayManagedDeviceLinkAdapter extends HostedSignalProtocolRelayBootstrapAdapter {
  linkDevice(
    request: HostedSignalProtocolRelayManagedDeviceLinkRequest,
  ): Promise<HostedSignalProtocolRelayManagedDeviceLinkResult>;
}

/** Compact, runtime-neutral Signal Protocol Relay client configuration. */
export interface HostedSignalProtocolClientOptions extends Omit<
  SignalProtocolClientCompositionOptions,
  'adapters' | 'identity' | 'sealedSender' | 'groups'
> {
  readonly groups?: HostedGroupOptions;
  readonly adapters: Omit<
    SignalProtocolClientCompositionOptions['adapters'],
    'relay' | 'remoteObjectStore'
  >;
  readonly hosted: {
    /** Public environment-scoped Signal Protocol Relay connection URL. */
    readonly relayUrl: string;
    readonly getIdentityAssertion: GetIdentityAssertion;
    /**
     * `register` (the default) resumes the stored session or registers a new
     * device. `recover` registers through an account recovery.
     *
     * `reregister` registers this device again with its stored identity and
     * device key, and skips the stored session. Use it only after a
     * `HostedSignalProtocolRelayDeviceUnknownError` and after the user confirms it. It asks
     * for a `register` assertion. The Relay can give a new device ID, so the
     * messages queued for the old device are lost.
     */
    readonly assertionPurpose?:
      | Exclude<IdentityAssertionPurpose, 'refresh'>
      | 'reregister';
    readonly assurance?: IdentityAssertionAssurance;
    readonly onProgress?: HostedSignalProtocolRelayIdentityProgressCallback;
    readonly sealedSenderAccessMode?: SealedSenderAccessMode;
    /**
     * Carries this account's profile key in each end-to-end encrypted 1:1
     * message and keeps the key that each contact sends. The SDK then
     * registers and grants the presence keys, so the app sends no key itself.
     *
     * The profile keys also control sealed sender. A hosted client sends a
     * sealed 1:1 message only when this option is set, and only to a contact
     * whose profile key `contacts` holds. Each other 1:1 message is
     * identified, so the Relay sees its sender. Until the client holds the
     * profile key of a contact, its messages to that contact are identified
     * and carry this account's profile key. The SDK also registers the access
     * key that it derives from this account's profile key, so a contact that
     * holds the profile key can send sealed messages to this account.
     */
    readonly profileKeys?: HostedSignalProtocolRelayProfileKeys;
    /** Called when a read of the own device list finds an added or a removed own device. */
    readonly onOwnDevicesChanged?: HostedSignalProtocolRelayOwnDevicesChangedCallback;
    /**
     * Applies a first-sync bundle that device 1 sends with
     * `sendHostedSignalProtocolRelayFirstSync`. The client binds it before
     * its first receive, so a bundle that waits in the mailbox of this
     * device arrives at it. The device writes the apply-once record of the
     * bundle after the callback resolves. When the callback throws, the
     * durable local receive queue gives the bundle again, also after a
     * restart. Without it, the device consumes each first sync and logs
     * the warning `FIRST_SYNC_UNHANDLED`.
     */
    readonly onFirstSync?: HostedSignalProtocolRelayFirstSyncCallback;
  };
}

export interface HostedSignalProtocolRelayIdentityMigrationOptions {
  readonly action: HostedSignalProtocolRelayIdentityMigrationAction;
  readonly adapter: HostedSignalProtocolRelayIdentityMigrationAdapter;
  readonly getIdentityAssertion: GetIdentityAssertion;
  readonly manifestVersion?: number;
  readonly operationId: string;
  readonly onProgress?: HostedSignalProtocolRelayIdentityProgressCallback;
  /** Public environment-scoped Signal Protocol Relay connection URL. */
  readonly relayUrl: string;
  readonly authorization:
    | {
        readonly kind: 'active-device';
        readonly storage: SignalProtocolLocalStore;
      }
    | {
        readonly kind: 'assertion';
        readonly providerRole: IdentityAssertionProviderRole;
      };
}

export interface HostedSignalProtocolRelayManagedDeviceLinkOptions extends Omit<
  SignalProtocolClientCompositionOptions,
  'adapters' | 'identity' | 'sealedSender' | 'groups'
> {
  readonly groups?: HostedGroupOptions;
  readonly adapters: Omit<
    SignalProtocolClientCompositionOptions['adapters'],
    'relay'
  >;
  readonly activeDeviceStorage: SignalProtocolLocalStore;
  /**
   * The group store of the active device. The link copies the master key of
   * each group that it lists. Default: the SDK group store on
   * `activeDeviceStorage`.
   *
   * The SDK group store serializes its writes per store instance. If a client
   * runs on the active device during the link, pass that client's group
   * store here, or stop that client before the link.
   */
  readonly activeGroupStore?: GroupStateStore;
  readonly hosted: {
    /** Public environment-scoped Signal Protocol Relay connection URL. */
    readonly relayUrl: string;
    /** Override the default authenticated device-link transport. */
    readonly adapter?: HostedSignalProtocolRelayManagedDeviceLinkAdapter;
    readonly onProgress?: HostedSignalProtocolRelayIdentityProgressCallback;
    readonly sealedSenderAccessMode?: SealedSenderAccessMode;
  };
}

interface StoredHostedRegistrationPreKey {
  algorithm: HostedSignalProtocolRelayRegistrationPreKey['algorithm'];
  keyId: number;
  publicKey: Base64;
  signature?: Base64;
}

interface StoredHostedRegistrationSnapshot {
  operationId: Base64;
  registrationId: number;
  signalIdentity: CompositeIdentityV1;
  oneTimePreKeys: StoredHostedRegistrationPreKey[];
  signedPreKeys: StoredHostedRegistrationPreKey[];
}

function uint32be(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new Error(
      'Signal Protocol Relay prekey ID must be an unsigned 32-bit integer',
    );
  }
  return new Uint8Array([value >>> 24, value >>> 16, value >>> 8, value]);
}

async function deriveHostedRegistrationOperationId(
  identity: CompositeIdentityV1,
  registrationId: number,
  prekeys: HostedSignalProtocolRelayRegistrationPreKeys,
): Promise<string> {
  const entries = [
    ...prekeys.signedPreKeys.map((prekey) => ({ ...prekey, kind: 1 })),
    ...prekeys.oneTimePreKeys.map((prekey) => ({ ...prekey, kind: 2 })),
  ].sort((left, right) => {
    const leftIdentifier = `${left.kind}:${left.algorithm}:${left.keyId}`;
    const rightIdentifier = `${right.kind}:${right.algorithm}:${right.keyId}`;
    return leftIdentifier < rightIdentifier
      ? -1
      : leftIdentifier > rightIdentifier
        ? 1
        : 0;
  });
  const material = entries.flatMap((prekey) => [
    new Uint8Array([prekey.kind, prekey.algorithm === 'ec-x25519' ? 1 : 10]),
    uint32be(prekey.keyId),
    lengthPrefixed(prekey.publicKey),
    lengthPrefixed(prekey.signature ?? new Uint8Array()),
  ]);
  const encodedIdentity = concatBytes(
    new Uint8Array([1, 1]),
    base64ToBytes(identity.x25519PublicKey),
    new Uint8Array([2]),
    base64ToBytes(identity.ed25519PublicKey),
  );
  return bytesToBase64(
    await sha256(
      concatBytes(
        stringToBytes('OpenE2EE Relay hosted registration operation v1\0'),
        uint32be(registrationId),
        lengthPrefixed(encodedIdentity),
        ...material,
      ),
    ),
  );
}

function encodeRegistrationPreKey(
  prekey: HostedSignalProtocolRelayRegistrationPreKey,
): StoredHostedRegistrationPreKey {
  return {
    algorithm: prekey.algorithm,
    keyId: prekey.keyId,
    publicKey: bytesToBase64(prekey.publicKey),
    ...(prekey.signature === undefined
      ? {}
      : { signature: bytesToBase64(prekey.signature) }),
  };
}

function decodeRegistrationPreKey(
  value: unknown,
  kind: 'one-time' | 'signed',
): HostedSignalProtocolRelayRegistrationPreKey {
  if (
    typeof value !== 'object' ||
    value === null ||
    !('algorithm' in value) ||
    !('keyId' in value) ||
    !('publicKey' in value) ||
    (value.algorithm !== 'ec-x25519' &&
      value.algorithm !== 'kem-ml-kem-1024') ||
    !Number.isSafeInteger(value.keyId) ||
    (value.keyId as number) < 0 ||
    (value.keyId as number) > 0xffff_ffff ||
    typeof value.publicKey !== 'string' ||
    !('signature' in value || kind === 'one-time') ||
    ('signature' in value && typeof value.signature !== 'string')
  ) {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  const publicKey = base64ToBytes(value.publicKey as Base64);
  const signature =
    'signature' in value ? base64ToBytes(value.signature as Base64) : undefined;
  if (
    publicKey.length === 0 ||
    publicKey.length > 4 * 1024 ||
    (signature !== undefined && signature.length !== 64) ||
    (kind === 'signed' && signature === undefined) ||
    (kind === 'one-time' &&
      value.algorithm === 'kem-ml-kem-1024' &&
      signature === undefined) ||
    (kind === 'one-time' &&
      value.algorithm === 'ec-x25519' &&
      signature !== undefined)
  ) {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  return {
    algorithm: value.algorithm,
    keyId: value.keyId as number,
    publicKey,
    ...(signature === undefined ? {} : { signature }),
  };
}

async function decodeRegistrationSnapshot(
  value: string,
  identity: CompositeIdentityV1,
  registrationId: number,
): Promise<{
  operationId: string;
  registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
}> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    !('operationId' in parsed) ||
    !('registrationId' in parsed) ||
    !('signalIdentity' in parsed) ||
    !('oneTimePreKeys' in parsed) ||
    !('signedPreKeys' in parsed) ||
    typeof parsed.operationId !== 'string' ||
    parsed.registrationId !== registrationId ||
    typeof parsed.signalIdentity !== 'object' ||
    parsed.signalIdentity === null ||
    !('version' in parsed.signalIdentity) ||
    parsed.signalIdentity.version !== identity.version ||
    !('x25519PublicKey' in parsed.signalIdentity) ||
    parsed.signalIdentity.x25519PublicKey !== identity.x25519PublicKey ||
    !('ed25519PublicKey' in parsed.signalIdentity) ||
    parsed.signalIdentity.ed25519PublicKey !== identity.ed25519PublicKey ||
    !Array.isArray(parsed.oneTimePreKeys) ||
    !Array.isArray(parsed.signedPreKeys) ||
    parsed.oneTimePreKeys.length === 0 ||
    parsed.oneTimePreKeys.length > 200 ||
    parsed.signedPreKeys.length !== 2 ||
    base64ToBytes(parsed.operationId as Base64).length !== 32
  ) {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  const registrationPreKeys = {
    oneTimePreKeys: parsed.oneTimePreKeys.map((prekey) =>
      decodeRegistrationPreKey(prekey, 'one-time'),
    ),
    signedPreKeys: parsed.signedPreKeys.map((prekey) =>
      decodeRegistrationPreKey(prekey, 'signed'),
    ),
  };
  const operationId = await deriveHostedRegistrationOperationId(
    identity,
    registrationId,
    registrationPreKeys,
  );
  if (operationId !== parsed.operationId) {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  return { operationId, registrationPreKeys };
}

type StoredIdentityKeyPair = NonNullable<
  Awaited<ReturnType<SignalProtocolLocalStore['getIdentityKey']>>
>;

interface HostedRegistrationSnapshot {
  operationId: string;
  registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
}

async function registrationSnapshotMetadataKey(
  prefix: HostedStoreRecordPrefix,
  publishableKey: string,
  identity: CompositeIdentityV1,
  registrationId: number,
): Promise<HostedStoreRecordKey> {
  return hostedStoreRecordKey(
    prefix,
    bytesToBase64(
      await sha256(
        concatBytes(
          stringToBytes(publishableKey),
          new Uint8Array([0]),
          uint32be(registrationId),
          base64ToBytes(identity.x25519PublicKey),
          base64ToBytes(identity.ed25519PublicKey),
        ),
      ),
    ),
  );
}

/** Derives the operation ID of a prekey set and stores the set under `metadataKey`. */
async function storeRegistrationSnapshot(
  storage: SignalProtocolLocalStore,
  metadataKey: HostedStoreRecordKey,
  identity: CompositeIdentityV1,
  registrationId: number,
  registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys,
): Promise<HostedRegistrationSnapshot> {
  const operationId = await deriveHostedRegistrationOperationId(
    identity,
    registrationId,
    registrationPreKeys,
  );
  const snapshot: StoredHostedRegistrationSnapshot = {
    operationId: operationId as Base64,
    registrationId,
    signalIdentity: identity,
    oneTimePreKeys: registrationPreKeys.oneTimePreKeys.map(
      encodeRegistrationPreKey,
    ),
    signedPreKeys: registrationPreKeys.signedPreKeys.map(
      encodeRegistrationPreKey,
    ),
  };
  await writeHostedStoreRecord(storage, metadataKey, JSON.stringify(snapshot));
  return { operationId, registrationPreKeys };
}

const HOSTED_BOOTSTRAP_LOCKS = createKeyedLocks();
const HOSTED_BOOTSTRAP_STORE_IDENTITY_OWNER = {};

function readHostedStoreIdentity(storage: SignalProtocolLocalStore): string | null {
  const identity: unknown = Reflect.get(storage, 'storeIdentity');
  return typeof identity === 'string' && identity.length > 0 ? identity : null;
}

function withHostedBootstrapLock<T>(
  storage: SignalProtocolLocalStore,
  operation: () => Promise<T>,
): Promise<T> {
  const scope = originLockScope(storage);
  if (scope !== null) {
    return withOriginLock(`open-e2ee:hosted-bootstrap:${scope}`, operation);
  }
  const storeIdentity = readHostedStoreIdentity(storage);
  if (storeIdentity !== null) {
    return withKeyedLock(
      HOSTED_BOOTSTRAP_LOCKS,
      HOSTED_BOOTSTRAP_STORE_IDENTITY_OWNER,
      storeIdentity,
      operation,
    );
  }
  return withKeyedLock(HOSTED_BOOTSTRAP_LOCKS, storage, 'bootstrap', operation);
}

async function verifyHostedEcSignedPreKeySignature(
  identity: CompositeIdentityV1,
  keyId: number,
  publicKey: PublicKey | Uint8Array,
  signature: Signature,
): Promise<boolean> {
  try {
    return await verifyPreKeySignature(
      identity,
      PREKEY_ALGORITHM_X25519,
      keyId,
      publicKey,
      signature,
    );
  } catch {
    return false;
  }
}

async function verifyHostedKemPreKeySignature(
  identity: CompositeIdentityV1,
  keyId: number,
  publicKey: PublicKey | Uint8Array,
  signature: Signature,
): Promise<boolean> {
  try {
    return await verifyMlKem1024PreKey(identity, keyId, publicKey, signature);
  } catch {
    return false;
  }
}

async function registrationPreKeysMatchIdentity(
  identity: CompositeIdentityV1,
  prekeys: HostedSignalProtocolRelayRegistrationPreKeys,
): Promise<boolean> {
  for (const prekey of prekeys.signedPreKeys) {
    if (prekey.signature === undefined) return false;
    const signature = bytesToBase64(prekey.signature) as Signature;
    const valid =
      prekey.algorithm === 'ec-x25519'
        ? await verifyHostedEcSignedPreKeySignature(
            identity,
            prekey.keyId,
            prekey.publicKey,
            signature,
          )
        : await verifyHostedKemPreKeySignature(
            identity,
            prekey.keyId,
            prekey.publicKey,
            signature,
          );
    if (!valid) return false;
  }
  for (const prekey of prekeys.oneTimePreKeys) {
    if (prekey.algorithm !== 'kem-ml-kem-1024') continue;
    if (prekey.signature === undefined) return false;
    const valid = await verifyHostedKemPreKeySignature(
      identity,
      prekey.keyId,
      prekey.publicKey,
      bytesToBase64(prekey.signature) as Signature,
    );
    if (!valid) return false;
  }
  return true;
}

/** @internal The registration snapshot of an identity, made once and then kept. */
export async function getOrCreateRegistrationSnapshot(
  storage: SignalProtocolLocalStore,
  publishableKey: string,
  identity: CompositeIdentityV1,
  registrationId: number,
  identityKeyPair: StoredIdentityKeyPair,
): Promise<HostedRegistrationSnapshot> {
  const metadataKey = await registrationSnapshotMetadataKey(
    REGISTRATION_SNAPSHOT_METADATA_PREFIX,
    publishableKey,
    identity,
    registrationId,
  );
  const stored = await readHostedStoreRecord(storage, metadataKey);
  if (stored) {
    const decoded = await decodeRegistrationSnapshot(stored, identity, registrationId);
    if (await registrationPreKeysMatchIdentity(identity, decoded.registrationPreKeys)) {
      return decoded;
    }
  }
  return storeRegistrationSnapshot(
    storage,
    metadataKey,
    identity,
    registrationId,
    await getOrCreateRegistrationPreKeys(storage, identityKeyPair),
  );
}

/**
 * Replaces the stored registration snapshot after the Relay refused its
 * operation ID for good. The new snapshot keeps the identity and the signed
 * prekeys and adds a fresh one-time batch, so its operation ID is new.
 */
async function replaceRefusedRegistrationSnapshot(
  storage: SignalProtocolLocalStore,
  publishableKey: string,
  identity: CompositeIdentityV1,
  identityKeyPair: StoredIdentityKeyPair,
): Promise<void> {
  const { registrationId } = identityKeyPair;
  const key = await registrationSnapshotMetadataKey(REGISTRATION_SNAPSHOT_METADATA_PREFIX, publishableKey, identity, registrationId);
  await storeRegistrationSnapshot(storage, key, identity, registrationId, await createReregistrationPreKeys(storage, identityKeyPair));
}

/**
 * The snapshot of a re-registration. It keeps the signed prekeys and adds a
 * fresh one-time batch of each type, so its operation ID is new. The Relay
 * then cannot answer it with an earlier registration of this identity.
 *
 * The snapshot stays pending until the Relay registers it, so a retry after a
 * lost answer repeats the same operation. `promote` makes it the stored
 * registration snapshot.
 */
async function getOrCreateReregistrationSnapshot(
  storage: SignalProtocolLocalStore,
  publishableKey: string,
  identity: CompositeIdentityV1,
  registrationId: number,
  identityKeyPair: StoredIdentityKeyPair,
): Promise<HostedRegistrationSnapshot & { promote(): Promise<void> }> {
  const [pendingKey, registeredKey] = await Promise.all(
    [
      REREGISTRATION_SNAPSHOT_METADATA_PREFIX,
      REGISTRATION_SNAPSHOT_METADATA_PREFIX,
    ].map((prefix) =>
      registrationSnapshotMetadataKey(
        prefix,
        publishableKey,
        identity,
        registrationId,
      ),
    ),
  );
  const stored = await readHostedStoreRecord(storage, pendingKey!);
  let snapshot: HostedRegistrationSnapshot | undefined;
  if (stored) {
    const decoded = await decodeRegistrationSnapshot(stored, identity, registrationId);
    if (await registrationPreKeysMatchIdentity(identity, decoded.registrationPreKeys)) {
      snapshot = decoded;
    }
  }
  snapshot ??= await storeRegistrationSnapshot(
    storage,
    pendingKey!,
    identity,
    registrationId,
    await createReregistrationPreKeys(storage, identityKeyPair),
  );
  return {
    ...snapshot,
    async promote() {
      const pending = await readHostedStoreRecord(storage, pendingKey!);
      if (pending) await writeHostedStoreRecord(storage, registeredKey!, pending);
      await deleteHostedStoreRecord(storage, pendingKey!);
    },
  };
}

async function getOrCreateSignedRegistrationPreKeys(
  storage: SignalProtocolLocalStore,
  identity: StoredIdentityKeyPair,
): Promise<HostedSignalProtocolRelayRegistrationPreKeys['signedPreKeys']> {
  const signalIdentity = createCompositeIdentityV1(identity);
  let signedPreKey = await storage.getEcSignedPreKey(undefined, 'aci');
  if (
    !signedPreKey ||
    !(await verifyHostedEcSignedPreKeySignature(
      signalIdentity,
      signedPreKey.keyId,
      signedPreKey.publicKey,
      signedPreKey.signature,
    ))
  ) {
    const nextSignedId = signedPreKey
      ? Math.max(signedPreKey.keyId, await storage.getEcSignedPreKeyMaxId('aci')) + 1
      : undefined;
    signedPreKey = await generateEcSignedPreKey(identity, nextSignedId);
    await storage.storeEcSignedPreKey(signedPreKey, 'aci');
  }
  let kyberPreKey = await storage.getKyberPreKey('aci');
  if (
    !kyberPreKey ||
    !(await verifyHostedKemPreKeySignature(
      signalIdentity,
      kyberPreKey.keyId,
      kyberPreKey.publicKey,
      kyberPreKey.signature,
    ))
  ) {
    const nextKyberId =
      Math.max(kyberPreKey?.keyId ?? 0, await storage.getKyberPreKeyMaxId('aci')) + 1;
    kyberPreKey = await generateKyberLastResortPreKey(identity, nextKyberId);
    await storage.storeKyberPreKey(kyberPreKey, 'aci');
  }
  return [
    {
      algorithm: 'ec-x25519',
      keyId: signedPreKey.keyId,
      publicKey: base64ToBytes(signedPreKey.publicKey),
      signature: base64ToBytes(signedPreKey.signature),
    },
    {
      algorithm: 'kem-ml-kem-1024',
      keyId: kyberPreKey.keyId,
      publicKey: base64ToBytes(kyberPreKey.publicKey),
      signature: base64ToBytes(kyberPreKey.signature),
    },
  ];
}

function registrationOneTimePreKeys(
  ecOneTimePreKeys: Awaited<
    ReturnType<SignalProtocolLocalStore['getEcOneTimePreKeys']>
  >,
  kemOneTimePreKeys: Awaited<
    ReturnType<SignalProtocolLocalStore['getKemOneTimePreKeys']>
  >,
): HostedSignalProtocolRelayRegistrationPreKeys['oneTimePreKeys'] {
  return [
    ...ecOneTimePreKeys.map((prekey) => ({
      algorithm: 'ec-x25519' as const,
      keyId: prekey.keyId,
      publicKey: base64ToBytes(prekey.publicKey),
    })),
    ...kemOneTimePreKeys.map((prekey) => ({
      algorithm: 'kem-ml-kem-1024' as const,
      keyId: prekey.keyId,
      publicKey: base64ToBytes(prekey.publicKey),
      signature: base64ToBytes(prekey.signature),
    })),
  ];
}

async function getOrCreateRegistrationPreKeys(
  storage: SignalProtocolLocalStore,
  identity: StoredIdentityKeyPair,
): Promise<HostedSignalProtocolRelayRegistrationPreKeys> {
  const signedPreKeys = await getOrCreateSignedRegistrationPreKeys(
    storage,
    identity,
  );
  let ecOneTimePreKeys = await storage.getEcOneTimePreKeys('aci');
  if (ecOneTimePreKeys.length === 0) {
    ecOneTimePreKeys = await generateEcOneTimePreKeys(
      HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT,
      0,
    );
    await storage.storeEcOneTimePreKeys(ecOneTimePreKeys, 'aci');
  }
  const signalIdentity = createCompositeIdentityV1(identity);
  const storedKemOneTimePreKeys = await storage.getKemOneTimePreKeys('aci');
  const validKemOneTimePreKeys: typeof storedKemOneTimePreKeys = [];
  for (const prekey of storedKemOneTimePreKeys) {
    if (
      await verifyHostedKemPreKeySignature(
        signalIdentity,
        prekey.keyId,
        prekey.publicKey,
        prekey.signature,
      )
    ) {
      validKemOneTimePreKeys.push(prekey);
    }
  }
  let kemOneTimePreKeys = validKemOneTimePreKeys;
  if (kemOneTimePreKeys.length === 0) {
    kemOneTimePreKeys = await generateKemOneTimePreKeys(
      identity,
      HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT,
      nextOneTimePreKeyId(storedKemOneTimePreKeys),
    );
    await storage.storeKemOneTimePreKeys(kemOneTimePreKeys, 'aci');
  }
  return {
    signedPreKeys,
    oneTimePreKeys: registrationOneTimePreKeys(
      ecOneTimePreKeys,
      kemOneTimePreKeys,
    ),
  };
}

/**
 * The prekeys of a re-registration. Each fresh batch starts above the highest
 * stored ID of its type, so no ID names a key that a peer may still address.
 */
async function createReregistrationPreKeys(
  storage: SignalProtocolLocalStore,
  identity: StoredIdentityKeyPair,
): Promise<HostedSignalProtocolRelayRegistrationPreKeys> {
  const signedPreKeys = await getOrCreateSignedRegistrationPreKeys(
    storage,
    identity,
  );
  const ecOneTimePreKeys = await generateEcOneTimePreKeys(
    HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT,
    nextOneTimePreKeyId(await storage.getEcOneTimePreKeys('aci')),
  );
  await storage.storeEcOneTimePreKeys(ecOneTimePreKeys, 'aci');
  const kemOneTimePreKeys = await generateKemOneTimePreKeys(
    identity,
    HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT,
    nextOneTimePreKeyId(await storage.getKemOneTimePreKeys('aci')),
  );
  await storage.storeKemOneTimePreKeys(kemOneTimePreKeys, 'aci');
  return {
    signedPreKeys,
    oneTimePreKeys: registrationOneTimePreKeys(
      ecOneTimePreKeys,
      kemOneTimePreKeys,
    ),
  };
}

function assertOperationId(value: string): string {
  if (!value || value.length > 128) {
    throw new Error('Signal Protocol Relay operation ID is invalid');
  }
  return value;
}

function assertIdentityAssertion(assertion: string): string {
  if (!assertion || assertion.length > 64 * 1024) {
    throw new Error('Identity provider returned an invalid assertion');
  }
  return assertion;
}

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
