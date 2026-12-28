/**
 * React Native hooks for `@open-e2ee/signal-protocol-sdk/hooks/react-native`.
 *
 * Isolates the optional `react-native` peer (`AppState`, `Platform`) from
 * platform-neutral React hooks.
 */

export {
  useSignalProtocolRelayLifecycle,
  useSignalProtocolRelayLifecycle as useRelayLifecycle,
  type UseSignalProtocolRelayLifecycleOptions,
  type UseSignalProtocolRelayLifecycleOptions as UseRelayLifecycleOptions,
} from './use-signal-relay-lifecycle';

export {
  useSignalProtocolRelayConnectionState,
  useSignalProtocolRelayConnectionState as useRelayConnectionState,
  type UseSignalProtocolRelayConnectionStateOptions,
  type UseSignalProtocolRelayConnectionStateOptions as UseRelayConnectionStateOptions,
} from './use-signal-relay-connection-state';
