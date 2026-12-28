/**
 * Encrypted Profile Module (`@open-e2ee/signal-protocol-sdk/profile`)
 *
 * Platform-neutral profile-key management and encrypted profile-field handling.
 * Convex-backed rotation and upload helpers live on
 * `@open-e2ee/signal-protocol-sdk/profile/convex`.
 *
 * Key Distribution:
 * - Profile keys travel inside DataMessage (field 6) with regular messages
 * - The profile service contract receives encrypted fields, not profile keys
 *
 * Blob Format:
 * ```
 * [nonce (12 bytes) || ciphertext || auth_tag (16 bytes)]
 * ```
 */

// Profile key generation & encryption/decryption
export { generateProfileKey, encryptProfileData, decryptProfileData } from './crypto';

// Own profile-key management
export {
  getOwnProfileKey,
  setOwnProfileKey,
  getOrCreateOwnProfileKey,
  getOwnProfileKeyBase64,
} from './own-profile-key';

// SDK-managed contact profile state contracts
export {
  UnidentifiedAccessMode,
  type UnidentifiedAccessModeType,
  type ContactProfileStateStore,
  type MutableContactProfileStateStore,
  storeReceivedProfileKey,
} from './contact-state';

// Profile cipher (padded field encryption/decryption)
export {
  encryptProfileName,
  decryptProfileName,
  encryptProfileString,
  decryptProfileString,
  encryptProfileField,
  decryptProfileField,
  padProfileField,
  unpadProfileField,
  encryptProfileAppData,
  decryptProfileAppData,
  PROFILE_NAME_PADDED_LENGTHS,
  PROFILE_ABOUT_PADDED_LENGTHS,
  PROFILE_EMOJI_PADDED_LENGTHS,
  PROFILE_APP_DATA_PADDED_LENGTHS,
  type ApplicationProfileData,
} from './cipher';
