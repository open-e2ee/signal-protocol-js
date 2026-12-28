/**
 * Group change encryption, decryption, and wire serialization helpers.
 */

import {
  SERVICE_ID_ACI,
  SERVICE_ID_PNI,
  decryptProfileKeyCiphertext,
  decryptUuid,
  encryptUuid,
  serviceIdBinary,
  type GroupSecretParams,
  type ServiceId,
} from "../protocol/zk/groups";
import { isNilUuid } from "../protocol/zk/groups/uid-struct";
import { generateRandomBytesSync } from "../crypto/random";
import { bytesToHex } from "../../encoding/hex";
import { EnabledState, MemberRole, type DecryptedAddBannedMember, type DecryptedAddMember, type DecryptedAddPendingMember, type DecryptedAddRequestingMember, type DecryptedApproveMember, type DecryptedDeleteBannedMember, type DecryptedGroupChange, type DecryptedModifyMemberLabel, type DecryptedModifyMemberRole, type DecryptedPendingMemberPromotion, type DecryptedPendingMemberRemoval, type DecryptedPniAciMemberPromotion, type DecryptedProfileKeyUpdate, type EncryptedChangeAddMember, type EncryptedChangeApproveMember, type EncryptedChangeBannedMember, type EncryptedChangeBannedMemberRemoval, type EncryptedChangeModifyMemberLabel, type EncryptedChangeModifyMemberRole, type EncryptedChangePendingMember, type EncryptedChangePendingMemberPromotion, type EncryptedChangePendingMemberRemoval, type EncryptedChangePniAciMemberPromotion, type EncryptedChangeProfileKeyUpdate, type EncryptedChangeRequestingMember, type EncryptedGroupChange } from "./types";

import { decryptDisappearingMessagesTimer, decryptGroupDescription, decryptGroupTitle, decryptLabelFromBlob, encryptDisappearingMessagesTimer, encryptGroupDescription, encryptGroupTitle, encryptLabelAsBlob, encryptMember, type PresentationContext } from "./encrypted-state";

import {
  validateChangeAccessControl,
  validateChangeIdentifiers,
  validateChangeMemberRoles,
} from "./change-actions";
import { assertEncryptedGroupChangeForm, deserializeEncryptedGroupChange, serializeEncryptedGroupChange } from "./wire";

import { aciToServiceIdBytes, assertServiceIdBytes } from "./manager-types";


export { aciToServiceIdBytes, assertServiceIdBytes };

/**
 * Encrypt and serialize a DecryptedGroupChange for server submission.
 *
 * The client deliberately leaves sourceUserId and groupId unset. A conforming
 * server derives and sets both before signing the accepted Actions.
 */
export function encryptAndSerializeChange(
  change: DecryptedGroupChange,
  secretParams: GroupSecretParams,
  memberPresentationContexts?: ReadonlyMap<string, PresentationContext>
): Uint8Array {
  const errors = [
    ...validateChangeIdentifiers(change),
    ...validateChangeAccessControl(change),
    ...validateChangeMemberRoles(change),
  ];
  if (errors.length > 0) {
    throw new Error(`INVALID_CHANGE: ${errors.join('; ')}`);
  }
  if (!Number.isSafeInteger(change.revision) || change.revision < 1) {
    throw new Error(
      'INVALID_CHANGE: change revision must be a positive safe integer'
    );
  }
  if (
    change.newIsAnnouncementGroup !== undefined &&
    change.newIsAnnouncementGroup !== EnabledState.ENABLED &&
    change.newIsAnnouncementGroup !== EnabledState.DISABLED
  ) {
    throw new Error(
      'INVALID_CHANGE: newIsAnnouncementGroup is outside its §7.8 domain'
    );
  }
  const { newInviteLinkPassword: actionPw } = change;
  if (
    actionPw !== undefined &&
    actionPw.length !== 16
  ) {
    throw new Error(
      'INVALID_CHANGE: newInviteLinkPassword must be exactly 16 bytes'
    );
  }
  const encrypted = encryptChangeFields(
    change,
    secretParams,
    memberPresentationContexts
  );
  assertEncryptedGroupChangeForm(encrypted, 'submission');
  return serializeEncryptedGroupChange(encrypted);
}

/**
 * Deserialize and decrypt a change from server.
 *
 * Restores JSON from bytes, then decrypts identity fields back to plaintext.
 */
export function deserializeAndDecryptChange(
  bytes: Uint8Array,
  secretParams: GroupSecretParams
): DecryptedGroupChange {
  return decryptChangeFields(deserializeEncryptedGroupChange(bytes), secretParams);
}

// ---------------------------------------------------------------------------
// Change field encryption helpers
// ---------------------------------------------------------------------------

/** Encrypt a 16-byte ACI as a UuidCiphertext. */
function encryptAci(secretParams: GroupSecretParams, aciBytes: Uint8Array): Uint8Array {
  const serviceId: ServiceId = { kind: SERVICE_ID_ACI, uuid: aciBytes };
  return encryptUuid(secretParams, serviceId);
}

/** Encrypt a 17-byte ServiceId (kind + uuid) as a UuidCiphertext. */
function encryptServiceIdBytes(
  secretParams: GroupSecretParams,
  serviceIdBytes: Uint8Array
): Uint8Array {
  if (serviceIdBytes.length !== 17) {
    throw new Error(`ServiceIdBytes must be 17 bytes, got ${serviceIdBytes.length}`);
  }
  const kind = serviceIdBytes[0];
  if (kind !== SERVICE_ID_ACI && kind !== SERVICE_ID_PNI) {
    throw new Error(`Invalid ServiceId kind byte: 0x${kind.toString(16).padStart(2, '0')}`);
  }
  const serviceId: ServiceId = { kind, uuid: serviceIdBytes.slice(1) };
  return encryptUuid(secretParams, serviceId);
}

/** Decrypt a UuidCiphertext back to 16-byte ACI UUID. */
function decryptAci(secretParams: GroupSecretParams, ciphertext: Uint8Array): Uint8Array {
  const serviceId = decryptUuid(secretParams, ciphertext);
  if (serviceId.kind !== SERVICE_ID_ACI) {
    throw new Error(`Expected ACI service ID, got kind ${serviceId.kind}`);
  }
  return serviceId.uuid;
}

/** Decrypt a UuidCiphertext back to 17-byte ServiceId binary. */
function decryptServiceIdBytes(
  secretParams: GroupSecretParams,
  ciphertext: Uint8Array
): Uint8Array {
  const serviceId = decryptUuid(secretParams, ciphertext);
  return serviceIdBinary(serviceId);
}

function decryptQuarantinableServiceId(
  secretParams: GroupSecretParams,
  ciphertext: Uint8Array,
  requiredKind?: typeof SERVICE_ID_ACI | typeof SERVICE_ID_PNI
): Uint8Array | undefined {
  let serviceId: ServiceId;
  try {
    serviceId = decryptUuid(secretParams, ciphertext);
  } catch {
    return undefined;
  }
  if (requiredKind !== undefined && serviceId.kind !== requiredKind) {
    throw new Error(
      `Expected service ID kind ${requiredKind}, got ${serviceId.kind}`
    );
  }
  return isNilUuid(serviceId.uuid)
    ? undefined
    : serviceIdBinary(serviceId);
}

// ---------------------------------------------------------------------------
// Member-level encryption/decryption for change actions
// ---------------------------------------------------------------------------

function encryptProfileKeyActionFields(
  secretParams: GroupSecretParams,
  member: { aciBytes: Uint8Array; profileKey: Uint8Array },
  presentationContext?: PresentationContext
): EncryptedChangeProfileKeyUpdate {
  const encryptedMember = encryptMember(
    secretParams,
    {
      ...member,
      role: MemberRole.DEFAULT,
      joinedAtRevision: 0,
      pniBytes: new Uint8Array(0),
      labelEmoji: '',
      labelString: '',
    },
    presentationContext
  );
  return {
    aciCiphertext: encryptedMember.userId,
    profileKeyCiphertext: encryptedMember.profileKey,
    presentation: encryptedMember.presentation,
  };
}

function decryptProfileKeyActionFields(
  secretParams: GroupSecretParams,
  member: EncryptedChangeProfileKeyUpdate
): DecryptedProfileKeyUpdate {
  const aciBytes = decryptAci(secretParams, member.aciCiphertext);
  return {
    aciBytes,
    profileKey: decryptProfileKeyCiphertext(
      secretParams,
      member.profileKeyCiphertext,
      aciBytes
    ),
  };
}

function encryptChangeAddMember(
  secretParams: GroupSecretParams,
  member: DecryptedAddMember,
  presentationContext?: PresentationContext
): EncryptedChangeAddMember {
  return {
    ...encryptProfileKeyActionFields(
      secretParams,
      member,
      presentationContext
    ),
    role: member.role,
    ...(member.joinedAtRevision === undefined
      ? {}
      : { joinedAtRevision: member.joinedAtRevision }),
  };
}

function decryptChangeAddMember(
  secretParams: GroupSecretParams,
  member: EncryptedChangeAddMember
): DecryptedAddMember {
  return {
    ...decryptProfileKeyActionFields(secretParams, member),
    role: member.role,
    ...(member.joinedAtRevision === undefined
      ? {}
      : { joinedAtRevision: member.joinedAtRevision }),
  };
}

function encryptChangePendingPromotion(
  secretParams: GroupSecretParams,
  member: DecryptedPendingMemberPromotion,
  presentationContext?: PresentationContext
): EncryptedChangePendingMemberPromotion {
  return {
    ...encryptProfileKeyActionFields(
      secretParams,
      member,
      presentationContext
    ),
    ...(member.role === undefined ? {} : { role: member.role }),
    ...(member.joinedAtRevision === undefined
      ? {}
      : { joinedAtRevision: member.joinedAtRevision }),
  };
}

function decryptChangePendingPromotion(
  secretParams: GroupSecretParams,
  member: EncryptedChangePendingMemberPromotion
): DecryptedPendingMemberPromotion {
  return {
    ...decryptProfileKeyActionFields(secretParams, member),
    ...(member.role === undefined ? {} : { role: member.role }),
    ...(member.joinedAtRevision === undefined
      ? {}
      : { joinedAtRevision: member.joinedAtRevision }),
  };
}

function encryptChangePniAciPromotion(
  secretParams: GroupSecretParams,
  member: DecryptedPniAciMemberPromotion,
  presentationContext?: PresentationContext
): EncryptedChangePniAciMemberPromotion {
  return {
    ...encryptChangePendingPromotion(
      secretParams,
      member,
      presentationContext
    ),
    pniCiphertext: encryptUuid(secretParams, {
      kind: SERVICE_ID_PNI,
      uuid: member.pniBytes,
    }),
  };
}

function decryptChangePniAciPromotion(
  secretParams: GroupSecretParams,
  member: EncryptedChangePniAciMemberPromotion
): DecryptedPniAciMemberPromotion {
  const pni = decryptUuid(secretParams, member.pniCiphertext);
  if (pni.kind !== SERVICE_ID_PNI) {
    throw new Error(`Expected PNI service ID, got kind ${pni.kind}`);
  }
  return {
    ...decryptChangePendingPromotion(secretParams, member),
    pniBytes: pni.uuid,
  };
}

function encryptChangePendingMember(
  secretParams: GroupSecretParams,
  pending: DecryptedAddPendingMember
): EncryptedChangePendingMember {
  if (pending.quarantined === true) {
    throw new Error(
      'INVALID_CHANGE: Quarantined pending entries cannot be submitted'
    );
  }
  return {
    serviceIdCiphertext: encryptServiceIdBytes(
      secretParams,
      pending.serviceIdBytes
    ),
    role: pending.role,
    ...(pending.addedByAci === undefined
      ? {}
      : { addedByAciCiphertext: encryptAci(secretParams, pending.addedByAci) }),
    ...(pending.timestamp === undefined ? {} : { timestamp: pending.timestamp }),
  };
}

function decryptChangePendingMember(
  secretParams: GroupSecretParams,
  pending: EncryptedChangePendingMember
): DecryptedAddPendingMember {
  const serviceIdBytes = decryptQuarantinableServiceId(
    secretParams,
    pending.serviceIdCiphertext
  );
  return {
    serviceIdBytes: serviceIdBytes ?? new Uint8Array(0),
    role: pending.role,
    ...(pending.addedByAciCiphertext === undefined
      ? {}
      : {
          addedByAci: decryptAci(
            secretParams,
            pending.addedByAciCiphertext
          ),
        }),
    ...(pending.timestamp === undefined ? {} : { timestamp: pending.timestamp }),
    // Preserve ciphertext for re-encryption on removal
    serviceIdCipherText: new Uint8Array(pending.serviceIdCiphertext),
    ...(serviceIdBytes === undefined ? { quarantined: true } : {}),
  };
}

function encryptChangePendingMemberRemoval(
  secretParams: GroupSecretParams,
  removal: DecryptedPendingMemberRemoval
): EncryptedChangePendingMemberRemoval {
  // Use the preserved ciphertext if available. Otherwise encrypt from plaintext
  if (removal.serviceIdCipherText.length > 0) {
    return { serviceIdCiphertext: removal.serviceIdCipherText };
  }
  return {
    serviceIdCiphertext: encryptServiceIdBytes(secretParams, removal.serviceIdBytes),
  };
}

function decryptChangePendingMemberRemoval(
  secretParams: GroupSecretParams,
  removal: EncryptedChangePendingMemberRemoval
): DecryptedPendingMemberRemoval {
  const serviceIdBytes = decryptQuarantinableServiceId(
    secretParams,
    removal.serviceIdCiphertext
  );
  return {
    serviceIdBytes: serviceIdBytes ?? new Uint8Array(0),
    serviceIdCipherText: new Uint8Array(removal.serviceIdCiphertext),
  };
}

function encryptChangeRequestingMember(
  secretParams: GroupSecretParams,
  member: DecryptedAddRequestingMember,
  presentationContext?: PresentationContext
): EncryptedChangeRequestingMember {
  if (member.quarantined === true) {
    throw new Error(
      'INVALID_CHANGE: Quarantined requesting entries cannot be submitted'
    );
  }
  const encryptedMember = encryptProfileKeyActionFields(
    secretParams,
    member,
    presentationContext
  );
  return {
    aciCiphertext: encryptedMember.aciCiphertext,
    profileKeyCiphertext: encryptedMember.profileKeyCiphertext,
    presentation: encryptedMember.presentation,
    ...(member.timestamp === undefined ? {} : { timestamp: member.timestamp }),
  };
}

function decryptChangeRequestingMember(
  secretParams: GroupSecretParams,
  member: EncryptedChangeRequestingMember
): DecryptedAddRequestingMember {
  const serviceIdBytes = decryptQuarantinableServiceId(
    secretParams,
    member.aciCiphertext,
    SERVICE_ID_ACI
  );
  if (serviceIdBytes === undefined) {
    return {
      aciBytes: new Uint8Array(0),
      profileKey: new Uint8Array(0),
      aciCipherText: new Uint8Array(member.aciCiphertext),
      profileKeyCipherText: new Uint8Array(member.profileKeyCiphertext),
      quarantined: true,
      ...(member.timestamp === undefined ? {} : { timestamp: member.timestamp }),
    };
  }
  return {
    ...decryptProfileKeyActionFields(secretParams, member),
    ...(member.timestamp === undefined ? {} : { timestamp: member.timestamp }),
  };
}

function encryptChangeApproveMember(
  secretParams: GroupSecretParams,
  member: DecryptedApproveMember
): EncryptedChangeApproveMember {
  return {
    aciCiphertext: encryptAci(secretParams, member.aciBytes),
    role: member.role,
  };
}

function decryptChangeApproveMember(
  secretParams: GroupSecretParams,
  member: EncryptedChangeApproveMember
): DecryptedApproveMember {
  return {
    aciBytes: decryptAci(secretParams, member.aciCiphertext),
    role: member.role,
  };
}

function encryptChangeModifyMemberRole(
  secretParams: GroupSecretParams,
  modify: DecryptedModifyMemberRole
): EncryptedChangeModifyMemberRole {
  return {
    aciCiphertext: encryptAci(secretParams, modify.aciBytes),
    role: modify.role,
  };
}

function decryptChangeModifyMemberRole(
  secretParams: GroupSecretParams,
  modify: EncryptedChangeModifyMemberRole
): DecryptedModifyMemberRole {
  return {
    aciBytes: decryptAci(secretParams, modify.aciCiphertext),
    role: modify.role,
  };
}

function encryptChangeBannedMember(
  secretParams: GroupSecretParams,
  member: DecryptedAddBannedMember
): EncryptedChangeBannedMember {
  if (member.quarantined === true) {
    throw new Error(
      'INVALID_CHANGE: Quarantined banned entries cannot be submitted'
    );
  }
  return {
    serviceIdCiphertext: encryptServiceIdBytes(
      secretParams,
      member.serviceIdBytes
    ),
    ...(member.timestamp === undefined ? {} : { timestamp: member.timestamp }),
  };
}

function decryptChangeBannedMember(
  secretParams: GroupSecretParams,
  member: EncryptedChangeBannedMember
): DecryptedAddBannedMember {
  const serviceIdBytes = decryptQuarantinableServiceId(
    secretParams,
    member.serviceIdCiphertext
  );
  return {
    serviceIdBytes: serviceIdBytes ?? new Uint8Array(0),
    ...(serviceIdBytes === undefined
      ? {
          serviceIdCipherText: new Uint8Array(member.serviceIdCiphertext),
          quarantined: true as const,
        }
      : {}),
    ...(member.timestamp === undefined ? {} : { timestamp: member.timestamp }),
  };
}

function encryptChangeBannedMemberRemoval(
  secretParams: GroupSecretParams,
  member: DecryptedDeleteBannedMember
): EncryptedChangeBannedMemberRemoval {
  return {
    serviceIdCiphertext:
      member.serviceIdCipherText !== undefined
        ? new Uint8Array(member.serviceIdCipherText)
        : encryptServiceIdBytes(secretParams, member.serviceIdBytes),
  };
}

function decryptChangeBannedMemberRemoval(
  secretParams: GroupSecretParams,
  member: EncryptedChangeBannedMemberRemoval
): DecryptedDeleteBannedMember {
  const serviceIdBytes = decryptQuarantinableServiceId(
    secretParams,
    member.serviceIdCiphertext
  );
  return {
    serviceIdBytes: serviceIdBytes ?? new Uint8Array(0),
    ...(serviceIdBytes === undefined
      ? { serviceIdCipherText: new Uint8Array(member.serviceIdCiphertext) }
      : {}),
  };
}

function encryptChangeModifyMemberLabel(
  secretParams: GroupSecretParams,
  modify: DecryptedModifyMemberLabel
): EncryptedChangeModifyMemberLabel {
  return {
    aciCiphertext: encryptAci(secretParams, modify.aciBytes),
    labelEmojiCiphertext: encryptLabelAsBlob(secretParams, modify.labelEmoji),
    labelStringCiphertext: encryptLabelAsBlob(secretParams, modify.labelString),
  };
}

function decryptChangeModifyMemberLabel(
  secretParams: GroupSecretParams,
  modify: EncryptedChangeModifyMemberLabel
): DecryptedModifyMemberLabel {
  return {
    aciBytes: decryptAci(secretParams, modify.aciCiphertext),
    labelEmoji: decryptLabelFromBlob(secretParams, modify.labelEmojiCiphertext),
    labelString: decryptLabelFromBlob(secretParams, modify.labelStringCiphertext),
  };
}

// ---------------------------------------------------------------------------
// Top-level change encryption/decryption
// ---------------------------------------------------------------------------

/**
 * Encrypt all identity fields in a DecryptedGroupChange.
 *
 * Walks each action type and encrypts ACI, PNI, and profileKey fields
 * using zkgroup primitives. Public policy and sequencing fields pass through.
 */
function encryptChangeFields(
  change: DecryptedGroupChange,
  secretParams: GroupSecretParams,
  memberPresentationContexts?: ReadonlyMap<string, PresentationContext>
): EncryptedGroupChange {
  const presentationFor = (aciBytes: Uint8Array): PresentationContext | undefined =>
    memberPresentationContexts?.get(bytesToHex(aciBytes));
  const randomness = (): Uint8Array => generateRandomBytesSync(32);

  return {
    revision: change.revision,

    // Membership
    newMembers: change.newMembers.map((m) =>
      encryptChangeAddMember(secretParams, m, presentationFor(m.aciBytes))
    ),
    deleteMembers: change.deleteMembers.map((aci) => encryptAci(secretParams, aci)),
    modifyMemberRoles: change.modifyMemberRoles.map((m) =>
      encryptChangeModifyMemberRole(secretParams, m)
    ),
    modifiedProfileKeys: change.modifiedProfileKeys.map((m) =>
      encryptProfileKeyActionFields(secretParams, m, presentationFor(m.aciBytes))
    ),

    // Pending members
    newPendingMembers: change.newPendingMembers.map((m) =>
      encryptChangePendingMember(secretParams, m)
    ),
    deletePendingMembers: change.deletePendingMembers.map((m) =>
      encryptChangePendingMemberRemoval(secretParams, m)
    ),
    promotePendingMembers: change.promotePendingMembers.map((m) =>
      encryptChangePendingPromotion(
        secretParams,
        m,
        presentationFor(m.aciBytes)
      )
    ),

    // Attributes
    newTitle:
      change.newTitle === undefined
        ? undefined
        : encryptGroupTitle(secretParams, randomness(), change.newTitle.value),
    newAvatar: change.newAvatar,
    newTimer:
      change.newTimer === undefined
        ? undefined
        : encryptDisappearingMessagesTimer(
            secretParams,
            randomness(),
            change.newTimer.duration
          ),

    // Access control (pass through)
    newAttributeAccess: change.newAttributeAccess,
    newMemberAccess: change.newMemberAccess,
    newInviteLinkAccess: change.newInviteLinkAccess,
    newMemberLabelAccess: change.newMemberLabelAccess,

    // Requesting members
    newRequestingMembers: change.newRequestingMembers.map((m) =>
      encryptChangeRequestingMember(secretParams, m, presentationFor(m.aciBytes))
    ),
    deleteRequestingMembers: change.deleteRequestingMembers.map((aciOrCiphertext) =>
      aciOrCiphertext.length === 65
        ? new Uint8Array(aciOrCiphertext)
        : encryptAci(secretParams, aciOrCiphertext)
    ),
    promoteRequestingMembers: change.promoteRequestingMembers.map((m) =>
      encryptChangeApproveMember(secretParams, m)
    ),

    // Invite link (pass through)
    newInviteLinkPassword: change.newInviteLinkPassword,

    // Description
    newDescription:
      change.newDescription === undefined
        ? undefined
        : encryptGroupDescription(secretParams, randomness(), change.newDescription.value),

    // Announcements (pass through)
    newIsAnnouncementGroup: change.newIsAnnouncementGroup,

    // Ban list
    newBannedMembers: change.newBannedMembers.map((m) =>
      encryptChangeBannedMember(secretParams, m)
    ),
    deleteBannedMembers: change.deleteBannedMembers.map((m) =>
      encryptChangeBannedMemberRemoval(secretParams, m)
    ),

    // PNI-ACI promotion
    promotePendingPniAciMembers: change.promotePendingPniAciMembers.map((m) =>
      encryptChangePniAciPromotion(
        secretParams,
        m,
        presentationFor(m.aciBytes)
      )
    ),

    // Labels
    modifyMemberLabels: change.modifyMemberLabels.map((m) =>
      encryptChangeModifyMemberLabel(secretParams, m)
    ),

    terminate: change.terminate,
  };
}

/**
 * Decrypt all identity fields in an EncryptedGroupChange.
 *
 * Reverses the encryption performed by encryptChangeFields().
 */
export function decryptChangeFields(
  encrypted: EncryptedGroupChange,
  secretParams: GroupSecretParams
): DecryptedGroupChange {
  if (!encrypted.sourceUserId) {
    throw new Error('INVALID_CHANGE: Signed Actions are missing server-set sourceUserId');
  }
  const change: DecryptedGroupChange = {
    editorServiceIdBytes: decryptServiceIdBytes(secretParams, encrypted.sourceUserId),
    revision: encrypted.revision,

    // Membership
    newMembers: encrypted.newMembers.map((m) =>
      decryptChangeAddMember(secretParams, m)
    ),
    deleteMembers: encrypted.deleteMembers.map((ct) => decryptAci(secretParams, ct)),
    modifyMemberRoles: encrypted.modifyMemberRoles.map((m) =>
      decryptChangeModifyMemberRole(secretParams, m)
    ),
    modifiedProfileKeys: encrypted.modifiedProfileKeys.map((m) =>
      decryptProfileKeyActionFields(secretParams, m)
    ),

    // Pending members
    newPendingMembers: encrypted.newPendingMembers.map((m) =>
      decryptChangePendingMember(secretParams, m)
    ),
    deletePendingMembers: encrypted.deletePendingMembers.map((m) =>
      decryptChangePendingMemberRemoval(secretParams, m)
    ),
    promotePendingMembers: encrypted.promotePendingMembers.map((m) =>
      decryptChangePendingPromotion(secretParams, m)
    ),

    // Attributes
    newTitle:
      encrypted.newTitle === undefined
        ? undefined
        : { value: decryptGroupTitle(secretParams, encrypted.newTitle) },
    newAvatar: encrypted.newAvatar,
    newTimer:
      encrypted.newTimer === undefined
        ? undefined
        : decryptDisappearingMessagesTimer(secretParams, encrypted.newTimer),

    // Access control (pass through)
    newAttributeAccess: encrypted.newAttributeAccess,
    newMemberAccess: encrypted.newMemberAccess,
    newInviteLinkAccess: encrypted.newInviteLinkAccess,
    newMemberLabelAccess: encrypted.newMemberLabelAccess,

    // Requesting members
    newRequestingMembers: encrypted.newRequestingMembers.map((m) =>
      decryptChangeRequestingMember(secretParams, m)
    ),
    deleteRequestingMembers: encrypted.deleteRequestingMembers.map((ct) => {
      const serviceIdBytes = decryptQuarantinableServiceId(
        secretParams,
        ct,
        SERVICE_ID_ACI
      );
      return serviceIdBytes === undefined
        ? new Uint8Array(ct)
        : serviceIdBytes.subarray(1);
    }),
    promoteRequestingMembers: encrypted.promoteRequestingMembers.map((m) =>
      decryptChangeApproveMember(secretParams, m)
    ),

    // Invite link (pass through)
    newInviteLinkPassword: encrypted.newInviteLinkPassword,

    // Description
    newDescription:
      encrypted.newDescription === undefined
        ? undefined
        : { value: decryptGroupDescription(secretParams, encrypted.newDescription) },

    // Announcements (pass through)
    newIsAnnouncementGroup: encrypted.newIsAnnouncementGroup,

    // Ban list
    newBannedMembers: encrypted.newBannedMembers.map((m) =>
      decryptChangeBannedMember(secretParams, m)
    ),
    deleteBannedMembers: encrypted.deleteBannedMembers.map((m) =>
      decryptChangeBannedMemberRemoval(secretParams, m)
    ),

    // PNI-ACI promotion
    promotePendingPniAciMembers: encrypted.promotePendingPniAciMembers.map((m) =>
      decryptChangePniAciPromotion(secretParams, m)
    ),

    // Labels
    modifyMemberLabels: encrypted.modifyMemberLabels.map((m) =>
      decryptChangeModifyMemberLabel(secretParams, m)
    ),

    terminate: encrypted.terminate,
  };
  const identifierErrors = validateChangeIdentifiers(change);
  if (identifierErrors.length > 0) {
    throw new Error(`INVALID_CHANGE: ${identifierErrors.join('; ')}`);
  }
  return change;
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------


