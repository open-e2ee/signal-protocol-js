/**
 * Convex-backed encrypted profile operations
 * (`@open-e2ee/signal-protocol-sdk/profile/convex`).
 *
 * Isolates the optional `convex` peer from platform-neutral profile encryption
 * and key management primitives on `@open-e2ee/signal-protocol-sdk/profile`.
 */

export {
  rotateOwnProfileKey,
  ProfileKeyRotationError,
  type ProfileKeyApi,
  type OwnEncryptedProfileSnapshot,
  type OwnEncryptedProfileStateStore,
  type ProfileKeyRotationStage,
} from './profile-key';

export { verifyUnidentifiedAccessMode } from './unidentified-access';

export {
  updateEncryptedProfile,
  type UpdateEncryptedProfileApi,
  type UpdateEncryptedProfileParams,
} from './update-service';
