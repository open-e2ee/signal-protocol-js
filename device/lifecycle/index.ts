/**
 * Device Lifecycle Module
 *
 * Manages device registration, stale detection, and re-registration.
 * Extracted from host lifecycle for testability.
 *
 * @example
 * ```typescript
 * import { DeviceLifecycleManager } from './';
 *
 * const manager = new DeviceLifecycleManager(userId, {
 *   vault,
 *   convex,
 *   api,
 *   keyStorage,
 *   logger,
 *   ...getDeviceLifecyclePlatform(),
 * });
 *
 * const result = await manager.initialize();
 * ```
  *
 * @deprecated Import from `@open-e2ee/signal-protocol-sdk/device`. This subpath is removed in v16.0.0.
 */
export { DeviceLifecycleManager } from './manager';
export { getLocalDeviceMetadata, getMissingMetadata } from './utils';

export type {
  // Dependency interfaces
  DeviceLifecyclePlatform,
  DeviceLifecycleConvexClient,
  DeviceLifecycleApi,
  KeyStorageOps,
  DeviceLifecycleLogger,
  DeviceLifecycleDeps,
  // Device info
  DeviceInfo,
  DeviceMetadata,
  // Results
  InitializationResult,
  StaleCheckResult,
  RegistrationResult,
  // Progress
  RegistrationStage,
  RegistrationProgress,
  OnProgress,
  // Options
  RegisterDeviceOptions,
  HandleStaleDeviceOptions,
  // State machine types (new)
  DeviceChoice,
  DeviceRegistrationState,
  VerifiedInitializationResult,
  ActionResult,
} from './types';
