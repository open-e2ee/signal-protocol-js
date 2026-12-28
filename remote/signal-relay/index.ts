/**
 * Provider-neutral client contracts for relay operations.
 *
 * `SignalProtocolRelayServer` separates protocol operations from backend transport,
 * persistence, authentication, and authorization. Applications can supply
 * their own transport or use `createHostedSignalProtocolClient()`.
 *
 * ## Usage
 *
 * ```typescript
 * import type { SignalProtocolRelayServer } from '@open-e2ee/signal-protocol-sdk/remote/signal-relay';
 *
 * // Advanced integration with an application-owned client transport.
 * const relay: SignalProtocolRelayServer = appSignalProtocolRelayTransport;
 * ```
 */

/**
 * Relay operations for envelope delivery, device registration, and prekeys.
 *
 * @see docs/INTERFACES.md
 */
export type {
  SignalProtocolRelayServer,
  SignalProtocolRelayServer as RelayServer,
  CompositeIdentityV1,
  ContentKind,
  DeliveryClass,
  Envelope,
  DeviceInfo,
  DeviceType,
  DeviceRegistration,
  GroupChangeEntry,
  GroupMemberDevice,
  IdentityType,
  PreKeyUpload,
  PreKeyBundle,
  PreKeyInventory,
  PreKeyMetadata,
  PreKeyPublicationPlan,
  RetryRequest,
  SealedSenderAuth,
  SignalProtocolRelayConnectionReason,
  SignalProtocolRelayConnectionReason as RelayConnectionReason,
  SignalProtocolRelayConnectionState,
  SignalProtocolRelayConnectionState as RelayConnectionState,
  Unsubscribe,
  AccountIdentityProvisioning,
  AccountIdentityRotation,
  SignalProtocolRelayGroupServer,
  SignalProtocolRelayGroupServer as RelayGroupServer,
  GroupChangePage,
  KeyRotationService,
  StaleSessionErrorCode,
  StaleSessionErrorData,
} from './types';

export {
  SignalProtocolRelayConnection as RelayConnection,
  createSignalProtocolRelayConnection as createRelayConnection,
} from '../../device/connection';
export type { SignalProtocolRelayConfig as RelayConfig } from '../../device/types';

// The in-memory adapter is exported here for convenient local composition.

