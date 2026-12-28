/**
 * Signal Protocol React Hooks
 *
 * This barrel exports all React hooks from the Signal Protocol library.
 * These are true React hooks (using useState, useEffect, etc.), distinct
 * from the event callback hooks in client/event-hooks.ts.
 *
 * @example
 * ```typescript
 * import { useKeyRotation, useSingleFlight } from './';
 * ```
 */
export { useSingleFlight } from './use-single-flight';
export {
  useKeyRotation,
  useKeyRotationWithControls,
  type UseKeyRotationOptions,
} from './use-key-rotation';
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
  useSignalProtocolRelayConnectionState,
  useSignalProtocolRelayConnectionState as useRelayConnectionState,
  type UseSignalProtocolRelayConnectionStateOptions,
  type UseSignalProtocolRelayConnectionStateOptions as UseRelayConnectionStateOptions,
} from './use-signal-relay-connection-state';
export {
  useSignalProtocolRelayLifecycle,
  useSignalProtocolRelayLifecycle as useRelayLifecycle,
  type UseSignalProtocolRelayLifecycleOptions,
  type UseSignalProtocolRelayLifecycleOptions as UseRelayLifecycleOptions,
} from './use-signal-relay-lifecycle';
