/**
 * Device Transfer Module
 *
 * SDK extension for device migration.
 * Secure device-to-device key transfer over an application-provided transport.
 *
 * Key features:
 * - Ephemeral ECDH keys for key agreement
 * - QR code with freshness verification for pairing
 * - AES-256-GCM for backup encryption
 * - Application-provided transport
 *
 * Security Properties:
 * - End-to-end encrypted transfer
 * - Out-of-band QR confirmation binds the transfer's ephemeral public key
 * - Fresh ephemeral key agreement for each transfer
 * - Relays receive only encrypted transfer packets
 */

import { resolveSignalProtocolLogger, type Logger } from '../logger';
import {
  generateECDHKeyPair,
  computeSharedSecret,
  generateRandomBytes,
  hkdf,
  hmac,
  aesGcmEncrypt,
  aesGcmDecrypt,
  bytesToBase64,
  base64ToBytes,
  stringToBytes,
  bytesToString,
  concatBytes,
  constantTimeEqual,
  secureZeroBytes,
} from '../internal/crypto';
import { asBase64 } from '../types/utils';
import type {
  TransferKeyPair,
  TransferQRCode,
  TransferProtocolOptions,
  TransferKeyDerivationContext,
  TransferPacket,
  DeviceBackup,
  EncryptedBackup,
  BackupIdentityKeyPair,
  TransferDeviceInfo,
} from './types';
import {
  QR_CODE_MAX_AGE,
  BACKUP_MAX_AGE,
  LEGACY_TRANSFER_PROTOCOL_VERSION,
  TRANSFER_PROTOCOL_VERSION,
  BACKUP_FORMAT_VERSION,
} from './types';

const QR_CODE_MAX_FUTURE_SKEW = 30_000;
const TRANSFER_V2_KDF_DOMAIN = 'SignalProtocol-DeviceTransfer-v2';
const TRANSFER_V2_BACKUP_AAD_DOMAIN = 'SignalProtocol-DeviceTransfer-BackupAAD-v2:';
const TRANSFER_V2_PACKET_MAC_DOMAIN = 'SignalProtocol-DeviceTransfer-AuthMAC-v2';

function isDerivationContext(value: unknown): value is TransferKeyDerivationContext {
  if (typeof value !== 'object' || value === null) return false;
  return (
    'secret' in value ||
    'senderPublicKey' in value ||
    'receiverPublicKey' in value ||
    'protocolVersion' in value ||
    'allowInsecureLegacyV1' in value
  );
}

function encodeLengthPrefixed(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + bytes.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

function buildBackupMetadataAad(metadata: EncryptedBackup['metadata']): Uint8Array {
  if (
    !metadata ||
    typeof metadata !== 'object' ||
    !Number.isInteger(metadata.version) ||
    !Number.isFinite(metadata.timestamp) ||
    !Number.isInteger(metadata.timestamp) ||
    !Number.isInteger(metadata.sizeBytes) ||
    metadata.sizeBytes < 0
  ) {
    throw new Error('Invalid encrypted backup metadata');
  }
  return stringToBytes(
    TRANSFER_V2_BACKUP_AAD_DOMAIN +
      JSON.stringify([metadata.version, metadata.timestamp, metadata.sizeBytes])
  );
}

function buildTransferPacketAuthTranscript(
  packet: TransferPacket,
  receiverPublicKey: string
): Uint8Array {
  const senderPubBytes = decodeCanonicalBase64(packet.senderPublicKey, 'Sender public key', 32);
  const receiverPubBytes = decodeCanonicalBase64(receiverPublicKey, 'Receiver public key', 32);
  const metaAad = buildBackupMetadataAad(packet.encryptedBackup?.metadata);
  if (
    typeof packet.encryptedBackup?.ciphertext !== 'string' ||
    typeof packet.encryptedBackup?.iv !== 'string' ||
    typeof packet.encryptedBackup?.authTag !== 'string'
  ) {
    throw new Error('Invalid encrypted backup in transfer packet');
  }
  return concatBytes(
    encodeLengthPrefixed(stringToBytes(TRANSFER_V2_PACKET_MAC_DOMAIN)),
    new Uint8Array([TRANSFER_PROTOCOL_VERSION, packet.compressed ? 1 : 0]),
    encodeLengthPrefixed(senderPubBytes),
    encodeLengthPrefixed(receiverPubBytes),
    encodeLengthPrefixed(metaAad),
    encodeLengthPrefixed(stringToBytes(packet.encryptedBackup.ciphertext)),
    encodeLengthPrefixed(stringToBytes(packet.encryptedBackup.iv)),
    encodeLengthPrefixed(stringToBytes(packet.encryptedBackup.authTag))
  );
}

function decodeCanonicalBase64(value: unknown, label: string, expectedLength: number): Uint8Array {
  if (typeof value !== 'string') throw new Error(`${label} must be Base64`);
  let decoded: Uint8Array;
  try {
    decoded = base64ToBytes(asBase64(value));
  } catch {
    throw new Error(`${label} must be Base64`);
  }
  if (decoded.length !== expectedLength || bytesToBase64(decoded) !== value) {
    throw new Error(`${label} must encode exactly ${expectedLength} bytes`);
  }
  return decoded;
}

// ============================================================================
// Transfer Key Generation
// ============================================================================

/**
 * Generate ephemeral key pair for device transfer
 *
 * Creates:
 * - ECDH key pair for key agreement
 * - Random secret for QR code HMAC verification
 *
 * These keys are single-use and should be wiped after transfer.
 */
export {};
export async function generateTransferKeyPair(providedLogger?: Logger): Promise<TransferKeyPair> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  logger.debug('Device Transfer: Generating transfer key pair', {
    category: 'Device',
    data: { operation: 'transfer-keygen' },
  });

  // Generate ECDH key pair
  const keyPair = await generateECDHKeyPair();

  // Generate random secret for HMAC verification
  const secret = await generateRandomBytes(32);

  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    secret: bytesToBase64(secret),
  };
}

/**
 * Wipe transfer keys from memory
 * Called after transfer completes or fails
 */
export function wipeTransferKeys(keyPair: TransferKeyPair, providedLogger?: Logger): void {
  const logger = resolveSignalProtocolLogger(providedLogger);
  try {
    // Check if already wiped
    if (!keyPair.publicKey || !keyPair.privateKey || !keyPair.secret) {
      return;
    }

    const publicKeyBytes = base64ToBytes(asBase64(keyPair.publicKey));
    const privateKeyBytes = base64ToBytes(asBase64(keyPair.privateKey));
    const secretBytes = base64ToBytes(asBase64(keyPair.secret));

    // Secure multi-pass zeroing (resistant to JIT dead-store elimination)
    secureZeroBytes(publicKeyBytes);
    secureZeroBytes(privateKeyBytes);
    secureZeroBytes(secretBytes);

    // Clear string references
    keyPair.publicKey = '';
    keyPair.privateKey = '';
    keyPair.secret = '';

    logger.debug('Device Transfer: Transfer keys wiped', {
      category: 'Device',
      data: { operation: 'transfer-wipe' },
    });
  } catch (error) {
    logger.warn('Device Transfer: Failed to wipe transfer keys', {
      category: 'Device',
      error: error as Error,
    });
  }
}

// ============================================================================
// QR Code Generation & Verification
// ============================================================================

/**
 * Generate QR code data for new device
 *
 * QR code contains:
 * - New device's public key (for ECDH key agreement)
 * - Version and device type (for compatibility)
 * - Timestamp (for freshness check)
 *
 * Security model:
 * - Physical proximity provides authentication (user scans in person)
 * - ECDH provides encryption of the actual transfer
 *
 * Old device scans this QR code to start the transfer.
 *
 * @param device - This device's metadata; the QR code omits an absent platform
 */
export async function generateTransferQRCode(
  keyPair: TransferKeyPair,
  device: TransferDeviceInfo,
  providedLogger?: Logger,
  options?: TransferProtocolOptions
): Promise<string> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  decodeCanonicalBase64(keyPair.publicKey, 'Transfer public key', 32);
  const useLegacyV1 = options?.allowInsecureLegacyV1 === true;
  if (!useLegacyV1) {
    decodeCanonicalBase64(keyPair.secret, 'Transfer pairing secret', 32);
  }
  const qrData: TransferQRCode = {
    publicKey: keyPair.publicKey,
    version: useLegacyV1 ? LEGACY_TRANSFER_PROTOCOL_VERSION : TRANSFER_PROTOCOL_VERSION,
    ...(useLegacyV1 ? {} : { secret: keyPair.secret }),
    ...(device.platform ? { deviceType: device.platform } : {}),
    timestamp: Date.now(),
  };

  logger.debug('Device Transfer: Generated QR code', {
    category: 'Device',
    data: {
      operation: 'transfer-qr-generate',
      deviceType: qrData.deviceType,
      version: qrData.version,
    },
  });

  return JSON.stringify(qrData);
}

/**
 * Verify QR code scanned from new device
 *
 * Verifies:
 * - Protocol version is compatible (v2 default; legacy v1 requires explicit opt-in)
 * - Out-of-band pairing secret is present and 32 bytes for v2
 * - Timestamp is recent (within 5 minutes)
 * - QR code structure is valid
 *
 * Returns the parsed transfer QR payload if valid.
 */
export async function verifyTransferQRCode(
  qrCodeData: string,
  providedLogger?: Logger,
  options?: TransferProtocolOptions
): Promise<TransferQRCode> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  const qrCode = JSON.parse(qrCodeData) as TransferQRCode;

  // Check version compatibility (no silent legacy downgrade)
  if (qrCode.version === TRANSFER_PROTOCOL_VERSION) {
    // v2 requires out-of-band 32-byte secret in QR payload
  } else if (qrCode.version === LEGACY_TRANSFER_PROTOCOL_VERSION) {
    if (options?.allowInsecureLegacyV1 !== true) {
      throw new Error(
        `Unsupported protocol version: ${qrCode.version}. Legacy unauthenticated v1 transfers are disabled by default; upgrade the other device first or opt in with allowInsecureLegacyV1: true.`
      );
    }
  } else {
    throw new Error(`Unsupported protocol version: ${qrCode.version}`);
  }

  if (!Number.isFinite(qrCode.timestamp) || !Number.isInteger(qrCode.timestamp)) {
    throw new Error('QR code timestamp must be a finite integer');
  }

  if (
    qrCode.deviceType !== undefined &&
    qrCode.deviceType !== 'ios' &&
    qrCode.deviceType !== 'android'
  ) {
    throw new Error('Invalid QR code device type');
  }

  // Check timestamp (must be within 5 minutes, with small clock skew tolerance)
  const age = Date.now() - qrCode.timestamp;
  if (age < -QR_CODE_MAX_FUTURE_SKEW) {
    throw new Error('QR code timestamp is too far in the future');
  }
  if (age > QR_CODE_MAX_AGE) {
    throw new Error('QR code expired');
  }

  // Validate public key exists
  if (!qrCode.publicKey) {
    throw new Error('QR code missing public key');
  }
  decodeCanonicalBase64(qrCode.publicKey, 'QR code public key', 32);

  if (qrCode.version === TRANSFER_PROTOCOL_VERSION) {
    if (!qrCode.secret) {
      throw new Error('QR code missing pairing secret');
    }
    decodeCanonicalBase64(qrCode.secret, 'QR code secret', 32);
  }

  logger.debug('Device Transfer: Verified QR code', {
    category: 'Device',
    data: {
      operation: 'transfer-qr-verify',
      deviceType: qrCode.deviceType,
      version: qrCode.version,
      age: age,
    },
  });

  return qrCode;
}

// ============================================================================
// Shared Secret Derivation
// ============================================================================

/**
 * Derive shared encryption and authentication keys from ECDH key agreement.
 *
 * Transfer Protocol v2 (default) binds the out-of-band QR `secret`, both
 * ephemeral public keys (`senderPublicKey || receiverPublicKey`), and
 * `protocolVersion = 2` into HKDF so an active relay MITM cannot substitute
 * `senderPublicKey`. Legacy v1 derivation is available only with explicit
 * `{ protocolVersion: 1, allowInsecureLegacyV1: true }`.
 */
export async function deriveTransferKeys(
  myPrivateKey: string,
  theirPublicKey: string,
  contextOrLogger?: TransferKeyDerivationContext | Logger,
  providedLogger?: Logger
): Promise<{
  encryptionKey: Uint8Array;
  authenticationKey: Uint8Array;
}> {
  const context = isDerivationContext(contextOrLogger) ? contextOrLogger : undefined;
  const logger = resolveSignalProtocolLogger(
    context ? providedLogger : (contextOrLogger as Logger | undefined) ?? providedLogger
  );

  if (!context) {
    throw new Error(
      'Transfer protocol v2 requires derivation context ({ secret, senderPublicKey, receiverPublicKey }); for legacy v1 interop pass { protocolVersion: 1, allowInsecureLegacyV1: true }.'
    );
  }

  const protocolVersion = context.protocolVersion ?? TRANSFER_PROTOCOL_VERSION;
  let salt: Uint8Array;
  let info: Uint8Array;
  let secretBytes: Uint8Array | undefined;

  if (protocolVersion === LEGACY_TRANSFER_PROTOCOL_VERSION) {
    if (context.allowInsecureLegacyV1 !== true) {
      throw new Error(
        'Legacy transfer protocol v1 key derivation requires explicit allowInsecureLegacyV1: true.'
      );
    }
    salt = new Uint8Array(32);
    info = stringToBytes('SignalProtocol-DeviceTransfer-v1');
  } else if (protocolVersion === TRANSFER_PROTOCOL_VERSION) {
    secretBytes = decodeCanonicalBase64(context.secret, 'Transfer pairing secret', 32);
    const senderPubBytes = decodeCanonicalBase64(
      context.senderPublicKey,
      'Transfer sender public key',
      32
    );
    const receiverPubBytes = decodeCanonicalBase64(
      context.receiverPublicKey,
      'Transfer receiver public key',
      32
    );
    salt = secretBytes;
    info = concatBytes(
      stringToBytes(TRANSFER_V2_KDF_DOMAIN),
      senderPubBytes,
      receiverPubBytes,
      secretBytes,
      new Uint8Array([TRANSFER_PROTOCOL_VERSION])
    );
  } else {
    throw new Error(`Unsupported transfer protocol version: ${protocolVersion}`);
  }

  // Compute shared secret via ECDH
  const sharedSecret = await computeSharedSecret(asBase64(myPrivateKey), asBase64(theirPublicKey));

  let derived: Uint8Array | undefined;
  try {
    // Derive 64 bytes: 32 for encryption, 32 for authentication
    derived = await hkdf(sharedSecret, salt, info, 64);

    // slice() copies, so the returned keys are independent of `derived`.
    const encryptionKey = derived.slice(0, 32);
    const authenticationKey = derived.slice(32, 64);

    logger.debug('Device Transfer: Derived transfer keys', {
      category: 'Device',
      data: { operation: 'transfer-derive-keys', protocolVersion },
    });

    return { encryptionKey, authenticationKey };
  } finally {
    // Wipe intermediate secrets regardless of success or failure.
    secureZeroBytes(sharedSecret as unknown as Uint8Array);
    if (secretBytes) {
      secureZeroBytes(secretBytes);
    }
    if (derived) {
      secureZeroBytes(derived);
    }
  }
}

/**
 * Attach a v2 HMAC-SHA256 authentication tag to a transfer packet binding
 * `protocolVersion`, `senderPublicKey`, `receiverPublicKey`, and `encryptedBackup`.
 */
export function authenticateTransferPacket(
  packet: TransferPacket,
  receiverPublicKey: string,
  authenticationKey: Uint8Array
): TransferPacket {
  if (authenticationKey.length !== 32) {
    throw new Error('Transfer authentication key must be 32 bytes');
  }
  const transcript = buildTransferPacketAuthTranscript(packet, receiverPublicKey);
  const authMac = bytesToBase64(hmac(authenticationKey, transcript));
  return {
    ...packet,
    protocolVersion: TRANSFER_PROTOCOL_VERSION,
    authMac,
  };
}

/**
 * Verify a received transfer packet's v2 HMAC-SHA256 authentication tag before
 * decrypting or restoring. Never falls back to legacy v1 on authentication failure.
 */
export function verifyTransferPacket(
  packet: TransferPacket,
  receiverPublicKey: string,
  authenticationKey: Uint8Array,
  options?: TransferProtocolOptions
): void {
  const version = packet.protocolVersion;
  if (version === TRANSFER_PROTOCOL_VERSION) {
    if (authenticationKey.length !== 32) {
      throw new Error('Transfer authentication key must be 32 bytes');
    }
    if (!packet.authMac) {
      throw new Error('Transfer packet authentication failed: missing authMac');
    }
    const providedMac = decodeCanonicalBase64(packet.authMac, 'Transfer packet authMac', 32);
    const transcript = buildTransferPacketAuthTranscript(packet, receiverPublicKey);
    const expectedMac = hmac(authenticationKey, transcript);
    if (!constantTimeEqual(providedMac, expectedMac)) {
      throw new Error('Transfer packet authentication failed');
    }
    return;
  }

  if (version === undefined || version === LEGACY_TRANSFER_PROTOCOL_VERSION) {
    if (options?.allowInsecureLegacyV1 === true) {
      return;
    }
    throw new Error(
      'Unauthenticated legacy v1 transfer packet rejected; upgrade the sending device first or pass allowInsecureLegacyV1: true.'
    );
  }

  throw new Error(`Unsupported transfer packet protocol version: ${version}`);
}

// ============================================================================
// Backup Validation
// ============================================================================

/**
 * Validate backup structure
 *
 * Checks that the backup has all required fields and is well-formed
 */
export function validateBackup(backup: DeviceBackup): void {
  const requiredFields = ['version', 'timestamp', 'deviceInfo', 'identityKey'];

  for (const field of requiredFields) {
    if (!(field in backup)) {
      throw new Error(`Invalid backup: missing field '${field}'`);
    }
  }

  if (backup.version !== BACKUP_FORMAT_VERSION) {
    throw new Error(`Unsupported backup version: ${backup.version}`);
  }

  if (
    !Number.isFinite(backup.timestamp) ||
    !Number.isInteger(backup.timestamp) ||
    backup.timestamp < 0
  ) {
    throw new Error('Invalid backup timestamp');
  }
  if (backup.timestamp > Date.now() + QR_CODE_MAX_FUTURE_SKEW) {
    throw new Error('Invalid backup timestamp: too far in the future');
  }
  if (Date.now() - backup.timestamp > BACKUP_MAX_AGE) {
    throw new Error('Backup expired');
  }

  // Validate identity key structure
  if (!backup.identityKey.dhKey || !backup.identityKey.signingKey) {
    throw new Error('Invalid identity key structure');
  }
  decodeCanonicalBase64(backup.identityKey.dhKey.publicKey, 'Identity DH public key', 32);
  decodeCanonicalBase64(backup.identityKey.dhKey.privateKey, 'Identity DH private key', 32);
  decodeCanonicalBase64(backup.identityKey.signingKey.publicKey, 'Identity signing public key', 32);
  decodeCanonicalBase64(
    backup.identityKey.signingKey.privateKey,
    'Identity signing private key',
    32
  );

  for (const forbiddenField of [
    'signedPreKey',
    'oneTimePreKeys',
    'sessions',
    'sessionCount',
    'senderKeys',
    'outbox',
  ]) {
    if (forbiddenField in backup) {
      throw new Error(`Invalid linked-device bundle: forbidden field '${forbiddenField}'`);
    }
  }

  const allowedFields = new Set(['version', 'timestamp', 'deviceInfo', 'identityKey']);
  for (const field of Object.keys(backup)) {
    if (!allowedFields.has(field)) {
      throw new Error(`Invalid linked-device bundle: forbidden field '${field}'`);
    }
  }
}

// ============================================================================
// Backup Encryption & Decryption
// ============================================================================

/**
 * Encrypt backup for secure transfer
 *
 * Uses AES-256-GCM with:
 * - Encryption key derived from ECDH shared secret
 * - Random IV (96 bits)
 * - Authentication tag (128 bits)
 */
export async function encryptBackup(
  backup: DeviceBackup,
  encryptionKey: Uint8Array,
  providedLogger?: Logger,
  options?: TransferProtocolOptions & { protocolVersion?: number }
): Promise<EncryptedBackup> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  const protocolVersion = options?.protocolVersion ?? TRANSFER_PROTOCOL_VERSION;
  if (
    protocolVersion === LEGACY_TRANSFER_PROTOCOL_VERSION &&
    options?.allowInsecureLegacyV1 !== true
  ) {
    throw new Error(
      'Legacy transfer protocol v1 backup encryption requires explicit allowInsecureLegacyV1: true.'
    );
  }
  if (
    protocolVersion !== TRANSFER_PROTOCOL_VERSION &&
    protocolVersion !== LEGACY_TRANSFER_PROTOCOL_VERSION
  ) {
    throw new Error(`Unsupported transfer protocol version: ${protocolVersion}`);
  }

  // Serialize backup to JSON
  const backupJson = JSON.stringify(backup);
  const backupBytes = stringToBytes(backupJson);
  const metadata = {
    version: backup.version,
    timestamp: backup.timestamp,
    sizeBytes: backupBytes.length,
  };
  const aad =
    protocolVersion === TRANSFER_PROTOCOL_VERSION ? buildBackupMetadataAad(metadata) : undefined;

  // Encrypt with AES-256-GCM (binding metadata via AAD in v2)
  const encrypted = await aesGcmEncrypt(encryptionKey, backupBytes, aad);

  logger.debug('Device Transfer: Encrypted backup', {
    category: 'Device',
    data: {
      operation: 'transfer-encrypt',
      sizeBytes: backupBytes.length,
      protocolVersion,
    },
  });

  return {
    ciphertext: encrypted.ciphertext,
    iv: encrypted.iv,
    authTag: encrypted.authTag,
    metadata,
  };
}

/**
 * Decrypt backup received from old device
 *
 * Verifies authentication tag (and metadata AAD in v2) before decryption.
 * Never falls back from v2 AAD decryption to unauthenticated v1.
 */
export async function decryptBackup(
  encryptedBackup: EncryptedBackup,
  encryptionKey: Uint8Array,
  providedLogger?: Logger,
  options?: TransferProtocolOptions & { protocolVersion?: number }
): Promise<DeviceBackup> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  const protocolVersion = options?.protocolVersion ?? TRANSFER_PROTOCOL_VERSION;
  if (
    protocolVersion === LEGACY_TRANSFER_PROTOCOL_VERSION &&
    options?.allowInsecureLegacyV1 !== true
  ) {
    throw new Error(
      'Legacy transfer protocol v1 backup decryption requires explicit allowInsecureLegacyV1: true.'
    );
  }
  if (
    protocolVersion !== TRANSFER_PROTOCOL_VERSION &&
    protocolVersion !== LEGACY_TRANSFER_PROTOCOL_VERSION
  ) {
    throw new Error(`Unsupported transfer protocol version: ${protocolVersion}`);
  }

  const aad =
    protocolVersion === TRANSFER_PROTOCOL_VERSION
      ? buildBackupMetadataAad(encryptedBackup.metadata)
      : undefined;

  // Decrypt with AES-256-GCM (automatically verifies auth tag and v2 metadata AAD)
  const decryptedBytes = await aesGcmDecrypt(
    encryptionKey,
    asBase64(encryptedBackup.ciphertext),
    asBase64(encryptedBackup.iv),
    asBase64(encryptedBackup.authTag),
    aad
  );

  // Parse JSON
  const backupJson = bytesToString(decryptedBytes);
  const backup = JSON.parse(backupJson) as DeviceBackup;

  // Validate structure and freshness
  validateBackup(backup);

  if (
    protocolVersion === TRANSFER_PROTOCOL_VERSION &&
    (backup.version !== encryptedBackup.metadata.version ||
      backup.timestamp !== encryptedBackup.metadata.timestamp ||
      decryptedBytes.length !== encryptedBackup.metadata.sizeBytes)
  ) {
    throw new Error('Encrypted backup metadata mismatch');
  }

  logger.debug('Device Transfer: Decrypted backup', {
    category: 'Device',
    data: {
      operation: 'transfer-decrypt',
      sizeBytes: decryptedBytes.length,
      identityOnly: true,
      protocolVersion,
    },
  });

  return backup;
}

// ============================================================================
// Complete Transfer Flow Helpers
// ============================================================================

/**
 * Old device: Prepare for transfer
 *
 * Steps:
 * 1. Generate transfer key pair
 * 2. Wait for new device's QR code
 * 3. Verify QR code
 * 4. Derive shared secret
 * 5. Create backup
 * 6. Encrypt backup
 * 7. Send to new device
 */
export async function prepareOldDeviceTransfer(providedLogger?: Logger): Promise<{
  keyPair: TransferKeyPair;
}> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  const keyPair = await generateTransferKeyPair(logger);

  logger.info('Device Transfer: Old device prepared for transfer', {
    category: 'Device',
    data: { operation: 'transfer-prepare-old' },
  });

  return { keyPair };
}

/**
 * New device: Prepare to receive transfer
 *
 * Steps:
 * 1. Generate transfer key pair
 * 2. Display QR code
 * 3. Wait for old device to scan
 * 4. Receive encrypted backup
 * 5. Decrypt backup
 * 6. Restore to local storage
 *
 * @param device - This device's metadata for the QR code
 */
export async function prepareNewDeviceTransfer(
  device: TransferDeviceInfo,
  providedLogger?: Logger,
  options?: TransferProtocolOptions
): Promise<{
  keyPair: TransferKeyPair;
  qrCode: string;
}> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  const keyPair = await generateTransferKeyPair(logger);
  const qrCode = await generateTransferQRCode(keyPair, device, logger, options);

  logger.info('Device Transfer: New device prepared for transfer', {
    category: 'Device',
    data: { operation: 'transfer-prepare-new' },
  });

  return { keyPair, qrCode };
}

/**
 * Calculate backup size estimate
 *
 * Helps display progress and validate data size
 */
export function estimateBackupSize(backup: DeviceBackup): number {
  const backupJson = JSON.stringify(backup);
  return backupJson.length; // Approximate size in bytes
}

/**
 * Format backup size for display
 */
export function formatBackupSize(sizeBytes: number): string {
  if (sizeBytes < 1024) {
    return `${sizeBytes} bytes`;
  } else if (sizeBytes < 1024 * 1024) {
    return `${(sizeBytes / 1024).toFixed(1)} KB`;
  } else {
    return `${(sizeBytes / (1024 * 1024)).toFixed(1)} MB`;
  }
}

/** Copy the present device metadata fields, and omit each absent one. */
function copyTransferDeviceInfo(device: TransferDeviceInfo): TransferDeviceInfo {
  return {
    ...(device.platform ? { platform: device.platform } : {}),
    ...(device.osVersion ? { osVersion: device.osVersion } : {}),
    ...(device.appVersion ? { appVersion: device.appVersion } : {}),
  };
}

/**
 * Create empty device backup template
 *
 * Used when building a backup incrementally
 *
 * @param device - This device's metadata; each absent field is omitted
 */
export function createEmptyBackup(device: TransferDeviceInfo): DeviceBackup {
  return {
    version: BACKUP_FORMAT_VERSION,
    timestamp: Date.now(),
    deviceInfo: copyTransferDeviceInfo(device),
    identityKey: {
      dhKey: { publicKey: '', privateKey: '' },
      signingKey: { publicKey: '', privateKey: '' },
    },
  };
}

// ============================================================================
// Storage Integration Functions
// ============================================================================
// These functions require a KeyStorage adapter to be provided

/**
 * Minimal storage interface for the identity-only linked-device bundle.
 */
export interface BackupStorage {
  getIdentityKey(): Promise<BackupIdentityKeyPair | null>;
  storeIdentityKey(key: BackupIdentityKeyPair): Promise<void>;
  /**
   * Run all restore writes in an adapter-backed atomic transaction or isolated
   * namespace. Rejecting the callback must leave the previously active state intact.
   */
  runRestoreTransaction<T>(operation: (transaction: BackupStorage) => Promise<T>): Promise<T>;
}

export interface RestoreDeviceBackupResult {
  status: 'complete' | 'incomplete';
  error?: Error;
}

/**
 * Create device backup from storage
 *
 * Exports the long-lived account identity only. The linked device generates
 * fresh device prekeys after import and establishes fresh sessions normally.
 *
 * @param storage - Key storage adapter to read from
 * @param device - This device's metadata; each absent field is omitted
 */
export async function createDeviceBackup(
  storage: BackupStorage,
  device: TransferDeviceInfo,
  providedLogger?: Logger
): Promise<DeviceBackup> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  logger.info('Device Transfer: Creating backup from storage', {
    category: 'Device',
    data: { operation: 'backup-create' },
  });

  // Export identity key
  const identityKey = await storage.getIdentityKey();
  if (!identityKey) {
    throw new Error('No identity key found - cannot create backup');
  }

  const backup: DeviceBackup = {
    version: BACKUP_FORMAT_VERSION,
    timestamp: Date.now(),
    deviceInfo: copyTransferDeviceInfo(device),
    identityKey,
  };

  logger.debug('Device Transfer: Backup created', {
    category: 'Device',
    data: {
      hasIdentityKey: true,
      freshPrekeysRequired: true,
    },
  });

  return backup;
}

/**
 * Restore device backup to storage
 *
 * Imports the account identity only. The linked device creates fresh device prekeys
 * and sessions after this transaction succeeds.
 *
 * This completely replaces existing keys (use with caution!)
 *
 * @param backup - Backup to restore
 * @param storage - Key storage adapter to write to
 */
export async function restoreDeviceBackup(
  backup: DeviceBackup,
  storage: BackupStorage,
  providedLogger?: Logger
): Promise<RestoreDeviceBackupResult> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  logger.info('Device Transfer: Starting backup restoration', {
    category: 'Device',
    data: { identityOnly: true },
  });

  try {
    validateBackup(backup);
    await storage.runRestoreTransaction(async (transaction) => {
      await transaction.storeIdentityKey(backup.identityKey);
    });
  } catch (cause) {
    const error = cause instanceof Error ? cause : new Error('Unknown backup restore failure');
    logger.error('Device Transfer: Backup restoration incomplete; old state retained', {
      category: 'Device',
      error,
      data: { identityOnly: true },
    });
    return { status: 'incomplete', error };
  }

  logger.info('Device Transfer: Backup restoration complete', {
    category: 'Device',
    data: { freshPrekeysRequired: true },
  });
  return { status: 'complete' };
}

/**
 * Old device: Prepare for transfer with backup capability
 *
 * Enhanced version that includes a getBackup callback
 *
 * @param storage - Key storage adapter
 * @param device - This device's metadata for the backup
 */
export async function prepareOldDeviceTransferWithBackup(
  storage: BackupStorage,
  device: TransferDeviceInfo,
  providedLogger?: Logger
): Promise<{
  keyPair: TransferKeyPair;
  getBackup: () => Promise<DeviceBackup>;
}> {
  const logger = resolveSignalProtocolLogger(providedLogger);
  const keyPair = await generateTransferKeyPair(logger);

  const getBackup = async (): Promise<DeviceBackup> =>
    createDeviceBackup(storage, device, logger);

  logger.info('Device Transfer: Old device prepared for transfer with backup', {
    category: 'Device',
    data: { operation: 'transfer-prepare-old-with-backup' },
  });

  return { keyPair, getBackup };
}
