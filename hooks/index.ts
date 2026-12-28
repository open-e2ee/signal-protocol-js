/**
 * Platform-neutral React hooks (`@open-e2ee/signal-protocol-sdk/hooks`).
 *
 * React Native hooks that read `AppState` or `Platform` (`useKeyRotation`,
 * `useKeyRotationWithControls`, `useRelayLifecycle`) live on
 * `@open-e2ee/signal-protocol-sdk/hooks/react-native`.
 */
export { useSingleFlight } from './use-single-flight';
export {
  useSessionHealth,
  type UseSessionHealthOptions,
  type UseSessionHealthResult,
} from './use-session-health';
export type { SessionHealthResult } from '../client/contracts/types';
export {
  useGroupMembership,
  type UseGroupMembershipOptions,
  type UseGroupMembershipResult,
} from './use-group-membership';
export {
  useSignalProtocolRelayConnectionState as useRelayConnectionState,
  type UseSignalProtocolRelayConnectionStateOptions as UseRelayConnectionStateOptions,
} from './use-signal-relay-connection-state';
