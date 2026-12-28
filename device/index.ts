/**
 * Device Transfer Module
 *
 * SDK extension for secure device-to-device migration.
 *
 * Key features:
 * - Ephemeral ECDH keys for key agreement
 * - QR code pairing with freshness verification
 * - AES-256-GCM encrypted backup transfer
 * - Application-provided transport or relay connection
 *
 * Security Properties:
 * - End-to-end encrypted transfer
 * - Out-of-band QR confirmation binds the transfer's ephemeral public key
 * - Fresh ephemeral key agreement for each transfer
 * - Relays receive only encrypted transfer packets
 */

// Transfer functions
export {
  generateTransferKeyPair,
  wipeTransferKeys,
  generateTransferQRCode,
  verifyTransferQRCode,
  deriveTransferKeys,
  authenticateTransferPacket,
  verifyTransferPacket,
  encryptBackup,
  decryptBackup,
  validateBackup,
  prepareOldDeviceTransfer,
  prepareNewDeviceTransfer,
  estimateBackupSize,
  formatBackupSize,
  createEmptyBackup,
  // Storage integration functions
  createDeviceBackup,
  restoreDeviceBackup,
  prepareOldDeviceTransferWithBackup,
} from './transfer';

// Transfer types (from transfer module)
export type { BackupStorage, RestoreDeviceBackupResult } from './transfer';

// Connection functions
export {
  SignalProtocolRelayConnection,
  createSignalProtocolRelayConnection,
  generateConnectionId,
} from './connection';

// Types
export type {
  // Transfer types
  TransferKeyPair,
  TransferQRCode,
  TransferProtocolOptions,
  TransferKeyDerivationContext,
  DeviceBackup,
  EncryptedBackup,
  TransferPacket,
  TransferSession,
  TransferStatus,
  BackupIdentityKeyPair,
  TransferDeviceInfo,
  // Connection types
  LocalConnection,
  ConnectionConfig,
  ConnectionRole,
  ConnectionStatus,
  ProgressCallback,
  DetailedProgressCallback,
  RetryConfig,
  SignalProtocolRelayConfig,
} from './types';

// Constants
export {
  DEFAULT_RETRY_CONFIG,
  QR_CODE_MAX_AGE,
  BACKUP_MAX_AGE,
  LEGACY_TRANSFER_PROTOCOL_VERSION,
  TRANSFER_PROTOCOL_VERSION,
  BACKUP_FORMAT_VERSION,
} from './types';

// Device name encryption/decryption
export { encryptDeviceName, decryptDeviceName } from './device-name-crypto';

// Device ID utilities (for non-React contexts)
export { getDeviceId, getDeviceIdSync, clearDeviceIdCache, preloadDeviceId } from './device-id';

// Device constants (shared across codebase)
export {
  DEVICE_ID_KEY,
  DEVICE_NAME_KEY,
  DEVICE_REGISTERED_USER_ID_KEY,
  DEVICE_OWNER_SENTINEL,
  LOCAL_IDENTITY_KEY,
  DEFAULT_DEVICE_ID,
  MAX_DEVICES,
} from './constants';

// Device Lifecycle Management (extracted from host lifecycle for testability)
export {
  DeviceLifecycleManager,
  getLocalDeviceMetadata,
  getMissingMetadata,
} from './lifecycle';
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
  // State machine
  DeviceChoice,
  DeviceRegistrationState,
  VerifiedInitializationResult,
  ActionResult,
} from './lifecycle';
