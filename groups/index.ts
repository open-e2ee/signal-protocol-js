/**
 * Public groups API.
 *
 * Group identity helpers and group state/contracts live here. This is the
 * supported import surface for app code instead of internal groups modules.
 */

export { GROUP_ID_PREFIX, isGroupId, createGroupId, extractGroupId } from '../internal/groups';
export type { GroupId } from '../internal/groups';

export {
  GroupManager,
  GroupAction,
  MemberRole,
  AccessRequired,
  EnabledState,
  applyGroupChange,
  validateChangeStructure,
  canPerformAction,
  createGroupInviteLink,
  parseGroupInviteLink,
  GROUP_TRUST_ROOT_VERSION,
  decodeGroupTrustRoot,
  encodeGroupTrustRoot,
} from '../internal/groups';

export type {
  DecryptedGroup,
  DecryptedMember,
  DecryptedGroupChange,
  AccessControl,
  DecryptedTimer,
  EncryptedGroup,
  GroupStateStore,
  GroupServer,
  GroupSnapshot,
  GroupChangeLogEntry,
  GroupManagerOptions,
  GroupMemberInput,
  PresentedGroupMemberInput,
  InvitedGroupMemberInput,
  OnSenderKeyRotation,
  OnEndorsementsInvalidated,
  GroupActionContext,
  GroupTrustRoot,
  GroupReceiveRecord,
  GroupFetchState,
  GroupFetchDenial,
  GroupRecordSource,
  GroupUnverifiedOrigin,
} from '../internal/groups';
export type { GroupAuthorization } from '../internal/groups/manager-types';
