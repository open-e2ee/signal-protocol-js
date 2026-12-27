/**
 * Profile Key Manager
 *
 * Profile-key management for encrypted profile fields and avatars.
 * Profile keys are 32-byte AES keys used to encrypt profile data (avatars, names).
 *
 * Key distribution:
 * - Profile keys travel inside DataMessage (field 6) with regular messages
 * - The profile service contract receives encrypted fields, not profile keys
 * - When receiving a message, extract profileKey and store it for that sender
 *
 * Blob format:
 * ```
 * [nonce (12 bytes) || ciphertext || auth_tag (16 bytes)]
 * ```
 * The IV is embedded in the blob - no separate IV storage needed.
 *
 */

import type { ConvexReactClient } from 'convex/react';
import type { FunctionReference } from 'convex/server';
import { uploadBinary, downloadBinary } from '../utils/binary-transfer';
import { bytesToBase64 } from '../internal/crypto';
import type { SignalProtocolLocalSecretVault } from '../types/api';
import { requireSecretVault } from '../local/vault/require';
import { updateEncryptedProfile, type UpdateEncryptedProfileApi } from './update-service';
import { getOwnProfileKey, OWN_PROFILE_KEY_ID } from './own-profile-key';
import { resolveSignalProtocolLogger, type Logger } from '../logger';
import { deriveAccessKey } from '../internal/protocol/sealed-sender/delivery-token';
import type { ApplicationProfileData } from './cipher';

// Re-export pure crypto functions from testable module
export {};
export {
  generateProfileKey,
  encryptProfileData,
  decryptProfileData,
  PROFILE_KEY_SIZE,
  NONCE_SIZE,
  AUTH_TAG_SIZE,
} from './crypto';

// Import for local use in this module
import { generateProfileKey, encryptProfileData, decryptProfileData } from './crypto';

export interface ProfileKeyApi {
  users: {
    getCurrentUser: FunctionReference<'query'>;
  };
  storage: {
    getBlobUrl: FunctionReference<'query'>;
    generateUploadUrl: FunctionReference<'mutation'>;
  };
  accounts: {
    setUnidentifiedAccess: FunctionReference<'mutation'>;
    getUnidentifiedAccessChecksum: FunctionReference<'query'>;
  };
}

export interface OwnEncryptedProfileSnapshot {
  name: string | null;
  about: string | null;
  avatarStorageId: string | null;
  applicationData: ApplicationProfileData | null;
}

export interface OwnEncryptedProfileStateStore {
  getOwnProfileSnapshot(userId: string): Promise<OwnEncryptedProfileSnapshot | null>;
}

export type ProfileKeyRotationStage =
  | 'load-profile'
  | 'encrypted-profile-upload'
  | 'unidentified-access-update'
  | 'avatar-upload'
  | 'local-key-commit';

export class ProfileKeyRotationError extends Error {
  readonly retryRequired = true;

  constructor(
    readonly stage: ProfileKeyRotationStage,
    cause: unknown
  ) {
    super(`Profile key rotation incomplete at ${stage}; retry is required`, { cause });
    this.name = 'ProfileKeyRotationError';
  }
}

// ============================================================================
// Profile Key Rotation
// ============================================================================

/**
 * Rotate own profile key (security event)
 *
 * Call this after revoking a recipient's profile access. It generates a new
 * key, re-encrypts the avatar, and uploads the new profile.
 *
 * Flow:
 * 1. Generate new profile key
 * 2. Re-encrypt and re-upload avatar with new key (mustReuploadAvatar: true)
 * 3. Only AFTER successful upload, store new key in the local secret vault
 *
 * The blocked user therefore cannot decrypt any future profile fetches.
 *
 * @param vault - Local secret vault that holds the profile key
 * @param convex - Convex client for avatar re-upload
 * @returns New profile key (base64)
 *
 */
export async function rotateOwnProfileKey(
  vault: SignalProtocolLocalSecretVault,
  convex: ConvexReactClient,
  api: ProfileKeyApi,
  encryptedProfileApi: UpdateEncryptedProfileApi,
  localStore: OwnEncryptedProfileStateStore,
  providedLogger?: Logger
): Promise<string> {
  const secretVault = requireSecretVault(vault, 'rotateOwnProfileKey');
  const logger = resolveSignalProtocolLogger(providedLogger);
  logger.info('Starting profile key rotation', { category: 'Profile' });

  // 1. Get current profile key (and any staged pending key from an interrupted rotation)
  const oldKey = await getOwnProfileKey(secretVault);
  const OWN_PROFILE_PENDING_KEY_ID = `${OWN_PROFILE_KEY_ID}_pending`;
  const pendingKey = await secretVault.getSecret(OWN_PROFILE_PENDING_KEY_ID).catch(() => null);

  // 2. Generate new profile key
  const newKey = await generateProfileKey();
  const newKeyBase64 = bytesToBase64(newKey);

  let stage: ProfileKeyRotationStage = 'load-profile';
  try {
    const currentUser = await convex.query(api.users.getCurrentUser, {});
    if (!currentUser?.uuid) {
      throw new Error('Cannot rotate profile key without a current user UUID');
    }
    const localProfile = await localStore.getOwnProfileSnapshot(currentUser._id);

    // Upload every new-key artifact while the old key remains locally active.
    stage = 'encrypted-profile-upload';
    await updateEncryptedProfile({
      convex,
      api: encryptedProfileApi,
      uuid: currentUser.uuid,
      name: localProfile?.name || '',
      about: localProfile?.about ?? undefined,
      avatarStorageId: localProfile?.avatarStorageId ?? undefined,
      applicationData: localProfile?.applicationData ?? undefined,
      profileKey: newKey,
      logger,
    });

    stage = 'unidentified-access-update';
    const newAccessKey = await deriveAccessKey(newKey);
    const newAccessKeyBase64 = bytesToBase64(newAccessKey);
    await convex.mutation(api.accounts.setUnidentifiedAccess, {
      unidentifiedAccessKey: newAccessKeyBase64,
    });

    stage = 'avatar-upload';
    await reencryptAndUploadAvatar(
      oldKey,
      pendingKey,
      newKey,
      secretVault,
      OWN_PROFILE_PENDING_KEY_ID,
      convex,
      api,
      localProfile?.avatarStorageId ?? null,
      logger
    );

    // The local active key is the transaction's commit marker.
    stage = 'local-key-commit';
    await secretVault.setSecret(OWN_PROFILE_KEY_ID, newKey);
    // Best-effort cleanup of the staged pending key now that active key is committed.
    await secretVault.deleteSecret(OWN_PROFILE_PENDING_KEY_ID).catch(() => undefined);
  } catch (cause) {
    logger.error('Profile key rotation incomplete; retry is mandatory', {
      category: 'Profile',
      error: cause instanceof Error ? cause : new Error('Unknown rotation failure'),
      data: { stage },
    });
    throw new ProfileKeyRotationError(stage, cause);
  }

  logger.info('Profile key rotation completed', { category: 'Profile' });

  return newKeyBase64;
}

/**
 * Re-encrypt current avatar with new profile key
 *
 * Reference pattern: Must re-upload avatar immediately during rotation
 * so blocked user cannot decrypt any future profile fetches.
 *
 * Persists `newKey` in a staged vault slot after decrypting the existing avatar
 * and BEFORE overwriting the R2 blob in place so a retry after an interrupted
 * commit can always recover the avatar without data loss.
 *
 * If user has no avatar, this is a no-op.
 */
async function reencryptAndUploadAvatar(
  oldKey: Uint8Array | null,
  pendingKey: Uint8Array | null,
  newKey: Uint8Array,
  secretVault: SignalProtocolLocalSecretVault,
  pendingKeyId: string,
  convex: ConvexReactClient,
  api: ProfileKeyApi,
  avatarKey: string | null,
  logger: Required<Logger>
): Promise<void> {
  if (!avatarKey) {
    logger.debug('No avatar to re-encrypt during rotation', { category: 'Profile' });
    return;
  }

  // 2. Download encrypted blob from R2
  const downloadUrl = await convex.query(api.storage.getBlobUrl, {
    key: avatarKey,
  });

  if (!downloadUrl) {
    // Must throw. If we cannot re-encrypt the avatar, we cannot complete rotation.
    // Returning silently would leave the avatar encrypted with the old key while
    // the new key is stored.
    logger.error('Could not get download URL for own avatar during rotation', {
      category: 'Profile',
      data: { avatarKey },
    });
    throw new Error('Cannot rotate: failed to get avatar download URL');
  }

  // 2. Download encrypted blob
  const encryptedBytes = await downloadBinary(downloadUrl);

  // 3. Decrypt with OLD key (or staged pending key if a previous rotation overwrote R2 before local-key-commit)
  if (!oldKey && !pendingKey) {
    // This should not happen - if we have an avatar, we should have a key
    logger.error('No old profile key for avatar decryption during rotation', {
      category: 'Profile',
    });
    throw new Error('Cannot rotate: missing old profile key');
  }

  let decryptedBytes: Uint8Array;
  if (oldKey) {
    try {
      decryptedBytes = await decryptProfileData(oldKey, encryptedBytes);
    } catch (oldKeyError) {
      if (!pendingKey) {
        throw oldKeyError;
      }
      decryptedBytes = await decryptProfileData(pendingKey, encryptedBytes);
    }
  } else {
    decryptedBytes = await decryptProfileData(pendingKey!, encryptedBytes);
  }

  // 4. Stage newKey in the local vault BEFORE overwriting the R2 blob in place
  // so that if local-key-commit (or upload acknowledgment) fails, a subsequent
  // retry can still decrypt the overwritten R2 avatar.
  await secretVault.setSecret(pendingKeyId, newKey);

  // 5. Re-encrypt with NEW key
  const reencryptedBytes = await encryptProfileData(newKey, decryptedBytes);

  // 6. Upload new blob with SAME R2 key (overwrites in place - no orphaned blobs!)
  const { url: uploadUrl } = await convex.mutation(api.storage.generateUploadUrl, {
    key: avatarKey,
  });
  const uploadResponse = await uploadBinary(uploadUrl, reencryptedBytes);
  if (!uploadResponse.ok) {
    throw new Error(`Failed to upload re-encrypted avatar: ${uploadResponse.statusText}`);
  }

  logger.info('Avatar re-encrypted and uploaded with new profile key', {
    category: 'Profile',
    data: { key: avatarKey },
  });
}
