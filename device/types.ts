/**
 * Device Transfer Type Definitions
 *
 * SDK extension for secure device-to-device migration.
 *
 * Key features:
 * - Ephemeral ECDH keys for key agreement
 * - QR code pairing with freshness verification
 * - AES-256-GCM encrypted backup transfer
 * - Application-provided transport
 *
 * Security Properties:
 * - End-to-end encrypted transfer
 * - Out-of-band QR confirmation binds the transfer's ephemeral public key
 * - Fresh ephemeral key agreement for each transfer
 * - Transports receive encrypted transfer packets
 */

import type { Logger } from '../logger';

// ============================================================================
// Transfer Key Types
// ============================================================================

/**
 * Ephemeral key pair for device transfer
 * Generated fresh for each transfer session
 */
export {};
export interface TransferKeyPair {
  /** Base64 ECDH public key */
  publicKey: string;
  /** Base64 ECDH private key */
  privateKey: string;
  /** Base64 random secret for HMAC verification */
  secret: string;
}

/**
 * QR code data structure
 * Displayed on new device, scanned by old device
 */
export interface TransferQRCode {
  /** New device's transfer public key */
  publicKey: string;
  /** Transfer protocol version (2 for authenticated v2; 1 for explicit legacy opt-in) */
  version: number;
  /** Out-of-band 32-byte pairing secret (Base64). Required in v2; omitted only in legacy v1. */
  secret?: string;
  /** Device platform type (absent when the new device did not supply it) */
  deviceType?: 'ios' | 'android';
  /** Creation timestamp (for freshness check) */
  timestamp: number;
}

/**
 * Protocol options for device transfer interop.
 */
export interface TransferProtocolOptions {
  /**
   * Explicitly opt into legacy unauthenticated Transfer Protocol v1 for
   * interop with an un-upgraded 15.3.0 device. Disabled by default and never
   * triggered as an automatic fallback after a v2 authentication failure.
   * Removed in v16.0.0.
   */
  allowInsecureLegacyV1?: boolean;
}

/**
 * Transcript and out-of-band secret context for transfer key derivation.
 */
export interface TransferKeyDerivationContext extends TransferProtocolOptions {
  /** Out-of-band 32-byte pairing secret from the QR code (Base64). Required in v2. */
  secret?: string;
  /** Old (sending) device's ephemeral X25519 public key (Base64). Required in v2. */
  senderPublicKey?: string;
  /** New (receiving) device's ephemeral X25519 public key (Base64). Required in v2. */
  receiverPublicKey?: string;
  /** Transfer protocol version (defaults to TRANSFER_PROTOCOL_VERSION = 2). */
  protocolVersion?: number;
}

// ============================================================================
// Backup Types (Serialized forms for JSON transfer)
// ============================================================================

/**
 * Identity key pair for backup/transfer (JSON-serializable).
 *
 * Uses plain strings instead of branded types because backups are
 * serialized to JSON for device transfer. The canonical `IdentityKeyPair`
 * type is in `keys/types.ts`.
 */
export interface BackupIdentityKeyPair {
  /** X25519 DH public/private key */
  dhKey: {
    publicKey: string;
    privateKey: string;
  };
  /** Ed25519 signing key */
  signingKey: {
    publicKey: string;
    privateKey: string;
  };
}

/**
 * Device metadata that a transfer QR code and a linked-device bundle carry.
 *
 * The shared `./device` entry reads no platform API. Get this from
 * `getTransferDeviceInfo()` in `./device/expo` or `./device/react-native`, or
 * supply it. Each absent field is omitted from the QR code and the bundle.
 */
export interface TransferDeviceInfo {
  platform?: 'ios' | 'android';
  osVersion?: string;
  appVersion?: string;
}

/**
 * Device transfer bundle.
 *
 * It transfers only the account identity needed to bind a new device. The new
 * device generates its own signed and one-time prekeys after import. Ratchet
 * sessions, sender-key state, message state, and outbox state never cross the
 * device boundary.
 */
export interface DeviceBackup {
  /** Backup format version */
  version: number;
  /** Creation timestamp */
  timestamp: number;

  /** Device metadata */
  deviceInfo: TransferDeviceInfo;

  /** Long-lived identity key */
  identityKey: BackupIdentityKeyPair;
}

/**
 * Encrypted backup ready for transfer
 */
export interface EncryptedBackup {
  /** Base64 encrypted backup */
  ciphertext: string;
  /** Base64 IV for AES-GCM */
  iv: string;
  /** Base64 authentication tag */
  authTag: string;
  /** Backup metadata */
  metadata: {
    version: number;
    timestamp: number;
    sizeBytes: number;
  };
}

/**
 * Transfer packet containing encrypted backup and sender's public key
 * The receiver needs the sender's public key to derive the encryption key via ECDH
 */
export interface TransferPacket {
  /** Transfer protocol version (2 for authenticated v2; omitted or 1 for legacy v1) */
  protocolVersion?: number;
  /** Base64 sender's ECDH public key */
  senderPublicKey: string;
  /** Encrypted backup data */
  encryptedBackup: EncryptedBackup;
  /**
   * Keyed HMAC-SHA256 authentication tag (Base64) binding protocolVersion,
   * senderPublicKey, receiverPublicKey, and encryptedBackup. Required in v2.
   */
  authMac?: string;
  /** SHA-256 checksum of encrypted data for verification */
  checksum: string;
  /** Total size in bytes for progress tracking */
  totalSize: number;
  /** Whether data is compressed */
  compressed: boolean;
}

// ============================================================================
// Transfer Session Types
// ============================================================================

/**
 * Transfer session state
 */
export interface TransferSession {
  /** Session ID */
  id: string;
  /** Role in transfer */
  role: 'sender' | 'receiver';
  /** Current status */
  status: TransferStatus;
  /** Transfer key pair (ephemeral) */
  keyPair?: TransferKeyPair;
  /** Partner's public key (from QR code) */
  partnerPublicKey?: string;
  /** Derived shared secret */
  sharedSecret?: Uint8Array;
  /** Error message if failed */
  error?: string;
  /** Transfer progress (0-100) */
  progress?: number;
}

/**
 * Transfer status enum
 */
export type TransferStatus = 'idle' | 'pairing' | 'transferring' | 'complete' | 'error';

// ============================================================================
// Connection Types
// ============================================================================

/**
 * Connection role
 */
export type ConnectionRole = 'sender' | 'receiver';

/**
 * Connection status
 */
export type ConnectionStatus =
  | 'idle'
  | 'advertising' // Receiver waiting for connection
  | 'discovering' // Sender looking for receiver
  | 'connecting' // Establishing connection
  | 'connected' // Connected and ready
  | 'transferring' // Data transfer in progress
  | 'complete' // Transfer complete
  | 'error' // Error occurred
  | 'closed'; // Connection closed

/**
 * Transfer progress callback (simple percentage)
 */
export type ProgressCallback = (progress: number) => void;

/**
 * Detailed transfer progress callback
 */
export type DetailedProgressCallback = (info: {
  percentage: number; // 0-100
  bytesTransferred: number;
  totalBytes: number;
  speed?: number; // bytes per second
}) => void;

/**
 * Local connection interface
 */
export interface LocalConnection {
  role: ConnectionRole;
  status: ConnectionStatus;
  error?: string;

  // Connection lifecycle
  connect(): Promise<void>;
  disconnect(): Promise<void>;

  // Data transfer
  sendData(data: TransferPacket): Promise<void>;
  receiveData(): Promise<TransferPacket>;

  // Progress tracking
  onProgress(callback: ProgressCallback): void;
}

/**
 * Connection configuration
 */
export interface ConnectionConfig {
  role: ConnectionRole;
  /** Unique device identifier */
  deviceId: string;
  /** Connection timeout (ms) */
  timeout?: number;
  /** Optional logger for transfer/runtime diagnostics */
  logger?: Logger;
}

/**
 * Retry configuration for network operations
 */
export interface RetryConfig {
  /** Maximum number of retry attempts */
  maxRetries: number;
  /** Initial delay in ms */
  initialDelay: number;
  /** Maximum delay in ms */
  maxDelay: number;
  /** Exponential backoff multiplier */
  backoffMultiplier: number;
}

/**
 * Relay channel configuration
 */
export interface SignalProtocolRelayConfig extends ConnectionConfig {
  createChannel: (channelId: string) => Promise<void>;
  uploadData: (channelId: string, data: string) => Promise<void>;
  downloadData: (channelId: string) => Promise<{ status: string; data: string | null }>;
  deleteChannel: (channelId: string) => Promise<void>;
  completeChannel: (channelId: string) => Promise<void>;
  retryConfig?: RetryConfig;
  /**
   * Optional receiver transfer key pair. When supplied on a receiver connection,
   * `receiveData()` authenticates the incoming packet's `authMac` before marking
   * the channel complete.
   */
  transferKeyPair?: TransferKeyPair;
  /**
   * Explicitly allow unauthenticated legacy v1 packets when `transferKeyPair`
   * is supplied on a receiver connection. Disabled by default.
   */
  allowInsecureLegacyV1?: boolean;
}

// ============================================================================
// Constants
// ============================================================================

/**
 * Default retry configuration
 */
export const DEFAULT_RETRY_CONFIG: RetryConfig = {
  maxRetries: 3,
  initialDelay: 1000, // 1 second
  maxDelay: 10000, // 10 seconds
  backoffMultiplier: 2, // Double delay each time
};

/**
 * QR code expiry time (5 minutes)
 */
export const QR_CODE_MAX_AGE = 5 * 60 * 1000;

/**
 * Maximum age of a device transfer backup (15 minutes)
 */
export const BACKUP_MAX_AGE = 15 * 60 * 1000;

/**
 * Legacy unauthenticated transfer protocol version (opt-in only in 15.x; removed in v16.0.0)
 */
export const LEGACY_TRANSFER_PROTOCOL_VERSION = 1;

/**
 * Transfer protocol version (distinct from BACKUP_FORMAT_VERSION)
 */
export const TRANSFER_PROTOCOL_VERSION = 2;

/**
 * Backup format version (distinct from TRANSFER_PROTOCOL_VERSION)
 */
export const BACKUP_FORMAT_VERSION = 2;
