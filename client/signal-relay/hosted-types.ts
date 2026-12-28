/**
 * Shared public and internal type contracts for hosted Signal Protocol Relay
 * bootstrap, identity migration, device linking, and client configuration.
 *
 * Extracted from client/hosted.ts so hosted-* modules depend on this leaf
 * type file without forming import cycles with client/hosted.ts.
 */

import type { CompositeIdentityV1 } from '../../keys/types';
import type { SignalProtocolRelayServer } from '../../remote/signal-relay/types';
import type { SignalProtocolLocalStore } from '../../types';
import type { GroupStateStore } from '../../internal/groups/manager';
import type { SignalProtocolClientCompositionOptions } from '../compose';
import type { SealedSenderAccessMode } from '../config';
import type { HostedSignalProtocolRelayFirstSyncCallback } from '../core/first-sync-bundle';
import type { HostedGroupOptions } from './hosted-group-authority';
import type { HostedSignalProtocolRelayProfileKeys } from './hosted-profile-keys';

/**
 * Called when a read of the own device list finds a change. `added` holds
 * the new own devices other than this device. `removed` holds the own
 * devices that the account no longer lists.
 */
export type HostedSignalProtocolRelayOwnDevicesChangedCallback = (change: {
  readonly added: readonly number[];
  readonly removed: readonly number[];
}) => void;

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
