/**
 * OpenE2EE Signal Protocol Relay client, typed facets, standalone helpers,
 * types, and errors (`@open-e2ee/signal-protocol-sdk/relay`).
 */

export {
  createRelayClient,
  resumeRelayClient,
  joinAccount,
  linkDevice,
  type RelayClientOptions,
  type RelayResumeOptions,
  type JoinAccountResult,
} from './client';

export type {
  RelayClient,
  DevicesFacet,
  PushFacet,
} from './facets';

export type { HostedSealedSenderConfig as RelaySealedSenderConfig } from '../client/config';

// Standalone helpers
export {
  hostedSignalProtocolRelaySandboxIdentity as sandboxIdentity,
  hostedSignalProtocolRelayDeviceOwnedIdentity as deviceOwnedIdentity,
  pullHostedSignalProtocolRelayAfterWake as pullAfterWake,
  hostedSignalProtocolRelayWakePresence as wakePresence,
  advanceHostedSignalProtocolRelayIdentityMigration as advanceIdentityMigration,
} from '../client/signal-relay/bootstrap';

export {
  deleteHostedSignalProtocolRelayAccount as deleteAccount,
  readHostedSignalProtocolRelayAccountDeletion as readAccountDeletion,
} from '../client/signal-relay/hosted-account-deletion';

export {
  resetRemovedHostedSignalProtocolRelayDevice as resetRemovedDevice,
} from '../client/signal-relay/provisioning/hosted-device-reset';

// Family 1 errors (exact same classes for instanceof parity; legacy error.name preserved in 15.x)
export {
  HostedSignalProtocolRelayHttpError as RelayHttpError,
  HostedSignalProtocolRelayUpgradeRequiredError as UpgradeRequiredError,
  HostedSignalProtocolRelayDeviceRevokedError as DeviceRevokedError,
  HostedSignalProtocolRelayDeviceUnknownError as DeviceUnknownError,
  HostedSignalProtocolRelayDeviceLinkError as DeviceLinkError,
  HostedSignalProtocolRelayPresenceError as PresenceError,
  type HostedSignalProtocolRelayPresenceErrorCode as PresenceErrorCode,
} from '../client/signal-relay/bootstrap';

export {
  HostedSignalProtocolRelayDeviceLinkRequiredError as DeviceLinkRequiredError,
} from '../client/signal-relay/hosted-device-link-required-error';

export {
  HostedSignalProtocolRelayDeviceProvisioningError as DeviceProvisioningError,
  type HostedSignalProtocolRelayDeviceProvisioningErrorCode as DeviceProvisioningErrorCode,
} from '../client/signal-relay/hosted-device-provisioning-error';

export {
  HostedSignalProtocolRelayResumeError as RelayResumeError,
  type HostedSignalProtocolRelayResumeErrorCode as RelayResumeErrorCode,
  type HostedSignalProtocolRelayResumePhase as RelayResumePhase,
  type HostedSignalProtocolRelayResumeProgress as RelayResumeProgress,
  type HostedSignalProtocolRelayResumeProgressCallback as RelayResumeProgressCallback,
} from '../client/signal-relay/hosted-resume-error';

export {
  HostedSignalProtocolRelayAccountDeletionError as AccountDeletionError,
  type HostedSignalProtocolRelayAccountDeletionErrorCode as AccountDeletionErrorCode,
  type HostedSignalProtocolRelayAccountDeletionOptions as AccountDeletionOptions,
  type HostedSignalProtocolRelayAccountDeletionReceipt as AccountDeletionReceipt,
} from '../client/signal-relay/hosted-account-deletion';

// Family 3 errors & lifecycle
export {
  SignalProtocolRelayProtocolError as RelayProtocolError,
  type SignalProtocolRelayProtocolErrorCode as RelayProtocolErrorCode,
  type SignalProtocolRelayProtocolRoute as RelayProtocolRoute,
} from '../client/send/device-set-reconciliation';

export {
  SendNeverAcceptedBySignalProtocolRelayError as RelaySendUnacceptedError,
  isSendNeverAcceptedBySignalProtocolRelayError as isRelaySendUnacceptedError,
  SignalProtocolRelayNameConflictError as RelayNameConflictError,
  isSignalProtocolRelayNameConflictError as isRelayNameConflictError,
} from '../types/errors';

export {
  bindSignalProtocolRelayLifecycle as bindRelayLifecycle,
  type SignalProtocolRelayLifecycleAppState as RelayLifecycleAppState,
  type SignalProtocolRelayLifecycleOptions as RelayLifecycleOptions,
} from '../client/signal-relay-wire/signal-relay-lifecycle';

// Family 1 types
export type {
  GetIdentityAssertion,
  IdentityAssertionAssurance,
  IdentityAssertionProviderRole,
  IdentityAssertionPurpose,
  IdentityAssertionRequest,
  ExternalMemberIdentityMode,
  MemberIdentityEcho,
  MemberResolveResult,
  HostedSignalProtocolRelayBootstrapAdapter as RelayBootstrapAdapter,
  HostedSignalProtocolRelayBootstrapRequest as RelayBootstrapRequest,
  HostedSignalProtocolRelayBootstrapResult as RelayBootstrapResult,
  HostedSignalProtocolRelayDeviceAuthentication as DeviceAuthentication,
  HostedSignalProtocolRelayIdentityMigrationAction as IdentityMigrationAction,
  HostedSignalProtocolRelayIdentityMigrationAdapter as IdentityMigrationAdapter,
  HostedSignalProtocolRelayIdentityMigrationOptions as IdentityMigrationOptions,
  HostedSignalProtocolRelayIdentityMigrationRequest as IdentityMigrationRequest,
  HostedSignalProtocolRelayIdentityMigrationSnapshot as IdentityMigrationSnapshot,
  HostedSignalProtocolRelayIdentityMigrationState as IdentityMigrationState,
  HostedSignalProtocolRelayIdentityProgress as IdentityProgress,
  HostedSignalProtocolRelayIdentityProgressCallback as IdentityProgressCallback,
  HostedSignalProtocolRelayManagedDeviceLinkAdapter as DeviceLinkAdapter,
  HostedSignalProtocolRelayManagedDeviceLinkOptions as DeviceLinkOptions,
  HostedSignalProtocolRelayManagedDeviceLinkRequest as DeviceLinkRequest,
  HostedSignalProtocolRelayManagedDeviceLinkResult as DeviceLinkResult,
  HostedSignalProtocolRelayMemberIdentity as MemberIdentity,
  HostedSignalProtocolRelayMemberStatement as MemberStatement,
  HostedSignalProtocolRelayMemberStatementOptions as MemberStatementOptions,
  HostedSignalProtocolRelayPresence as Presence,
  HostedSignalProtocolRelayPresenceAccount as PresenceAccount,
  HostedSignalProtocolRelayPresenceApproximateLastSeen as PresenceApproximateLastSeen,
  HostedSignalProtocolRelayPresenceAudience as PresenceAudience,
  HostedSignalProtocolRelayPresenceLastSeenPolicy as PresenceLastSeenPolicy,
  HostedSignalProtocolRelayPresenceMode as PresenceMode,
  HostedSignalProtocolRelayPresencePolicy as PresencePolicy,
  HostedSignalProtocolRelayPresenceSetting as PresenceSetting,
  HostedSignalProtocolRelayPresenceStatus as PresenceStatus,
  HostedSignalProtocolRelayPresenceVisibility as PresenceVisibility,
  HostedSignalProtocolRelayProfileKeys as ProfileKeys,
  HostedSignalProtocolRelayPushPlatform as PushPlatform,
  HostedSignalProtocolRelayPushProfile as PushProfile,
  HostedSignalProtocolRelayPushRegistration as PushRegistration,
  HostedSignalProtocolRelayTokenPushRegistration as TokenPushRegistration,
  HostedSignalProtocolRelayWebPushRegistration as WebPushRegistration,
  HostedSignalProtocolRelayRegistrationPreKey as RegistrationPreKey,
  HostedSignalProtocolRelayRegistrationPreKeys as RegistrationPreKeys,
  HostedSignalProtocolRelayWakeClient as WakeClient,
  HostedSignalProtocolRelayWakeOptions as WakeOptions,
  HostedSignalProtocolRelayWakePresence as WakePresence,
  HostedSignalProtocolRelayWakeResult as WakeResult,
} from '../client/signal-relay/bootstrap';

export type {
  HostedSignalProtocolRelayDeviceLinkApprovalOptions as DeviceLinkApprovalOptions,
  HostedSignalProtocolRelayOwnDevice as OwnDevice,
  HostedSignalProtocolRelayOwnDevicesChangedCallback as OwnDevicesChangedCallback,
} from '../client/signal-relay/provisioning/hosted-device-management';

export type {
  HostedSignalProtocolRelayFirstSyncBundle as FirstSyncBundle,
  HostedSignalProtocolRelayFirstSyncCallback as FirstSyncCallback,
  HostedSignalProtocolRelayFirstSyncContact as FirstSyncContact,
  HostedSignalProtocolRelayFirstSyncOptions as FirstSyncOptions,
} from '../client/signal-relay/provisioning/hosted-device-first-sync';

export type {
  HostedSignalProtocolRelayJoinOptions as JoinAccountOptions,
} from '../client/signal-relay/provisioning/hosted-device-join';

export type {
  HostedSignalProtocolRelayDeviceResetOptions as DeviceResetOptions,
} from '../client/signal-relay/provisioning/hosted-device-reset';
