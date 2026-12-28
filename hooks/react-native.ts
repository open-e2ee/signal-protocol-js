/**
 * React Native hooks for `@open-e2ee/signal-protocol-sdk/hooks/react-native`.
 *
 * Isolates the optional `react-native` peer (`AppState`, `Platform`) from
 * platform-neutral React hooks on `@open-e2ee/signal-protocol-sdk/hooks`.
 */

export {
  useKeyRotation,
  useKeyRotationWithControls,
  type UseKeyRotationOptions,
} from './use-key-rotation';

export {
  useSignalProtocolRelayLifecycle as useRelayLifecycle,
  type UseSignalProtocolRelayLifecycleOptions as UseRelayLifecycleOptions,
} from './use-signal-relay-lifecycle';

export {
  useSignalProtocolRelayConnectionState as useRelayConnectionState,
  type UseSignalProtocolRelayConnectionStateOptions as UseRelayConnectionStateOptions,
} from './use-signal-relay-connection-state';
