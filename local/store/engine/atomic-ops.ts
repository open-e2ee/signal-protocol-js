/**
 * Shared 2-Phase Atomic Store Operations & Contact Trust Logic
 *
 * Single owner of:
 *   - Contact identity TOFU, rotation, verification, unverification, and trust checks
 *   - 2-phase `prepare -> atomicApply(checks, ops)` for `commitSessionTrust`
 *   - 2-phase atomic `storeSenderKeyRecord` (with skipped keys, receive work, handoff invalidation)
 *   - Atomic `acceptContactIdentityRotationAndDeleteSessions`
 */

import {
  acceptContactIdentityRotation as acceptRotation,
  createUnverifiedContactIdentityRecord,
  evaluateContactIdentityCandidate,
  unverifyContactIdentityRecord,
  validateContactIdentityRecord,
  verifyContactIdentityRecord,
} from '../../../keys/identity';
import type { CompositeIdentityV1, ContactIdentityRecord, IdentityType } from '../../../keys/types';
import type { SenderKeyState } from '../../../internal/protocol/sender-keys/manager';
import type {
  SenderKeyReceiveCommit,
  SenderKeyRecordWriteOptions,
  SessionTrustCommit,
} from '../../../types';
import type { ProtocolAddress } from '../../../types/address';
import { assertCurrentSessionRecord } from '../../../types/session';
import { IdentityKeyChange } from '../../../types/trust';
import { assertReceiveWork } from '../receive-work';
import type { AtomicCheck, AtomicOp, LocalStoreDriver } from './driver';

export async function saveContactIdentityWithDriver(
  driver: LocalStoreDriver,
  address: ProtocolAddress,
  identity: CompositeIdentityV1,
  identityType: IdentityType,
  suppliedCommitment?: Uint8Array
): Promise<IdentityKeyChange> {
  driver.ensureInitialized?.();
  driver.beforeWrite?.('saveContactIdentity');
  for (;;) {
    const { record: existing, token } = await driver.getVersionedContactIdentity(
      address.userId,
      identityType
    );
    if (existing) validateContactIdentityRecord(existing);
    const status = evaluateContactIdentityCandidate(existing, identity, suppliedCommitment);
    if (status === 'NEW') {
      const created = createUnverifiedContactIdentityRecord(identity, Date.now());
      validateContactIdentityRecord(created);
      const written = await driver.putContactIdentity(
        address.userId,
        identityType,
        created,
        token,
        'create'
      );
      if (written === false) continue;
      return IdentityKeyChange.NEW_IDENTITY;
    }
    if (status === 'MATCH') return IdentityKeyChange.UNCHANGED;
    if (status === 'ROLLBACK') return IdentityKeyChange.ROLLBACK;
    return IdentityKeyChange.CHANGED;
  }
}

export async function getContactIdentityWithDriver(
  driver: LocalStoreDriver,
  address: ProtocolAddress,
  identityType: IdentityType
): Promise<ContactIdentityRecord | null> {
  driver.ensureInitialized?.();
  const { record } = await driver.getVersionedContactIdentity(address.userId, identityType);
  if (!record) return null;
  validateContactIdentityRecord(record);
  return record;
}

export async function acceptContactIdentityRotationWithDriver(
  driver: LocalStoreDriver,
  address: ProtocolAddress,
  identity: CompositeIdentityV1,
  identityType: IdentityType,
  suppliedCommitment?: Uint8Array
): Promise<ContactIdentityRecord> {
  driver.ensureInitialized?.();
  driver.beforeWrite?.('acceptContactIdentityRotationAndDeleteSessions');
  const { record: existing, token } = await driver.getVersionedContactIdentity(
    address.userId,
    identityType
  );
  if (!existing) throw new Error('Cannot rotate an unseen identity');
  const replacement = acceptRotation(existing, identity, Date.now(), suppliedCommitment);
  validateContactIdentityRecord(replacement);

  const checks: AtomicCheck[] = [
    {
      kind: 'contact-identity-match',
      userId: address.userId,
      identityType,
      expectedIdentity: existing.identity,
      expectedToken: token,
    },
  ];
  const ops: AtomicOp[] = [
    {
      kind: 'put-contact-identity',
      userId: address.userId,
      identityType,
      record: replacement,
    },
    {
      kind: 'delete-sessions-for-user',
      userId: address.userId,
    },
    {
      kind: 'delete-sender-key-handoffs-for-account',
      userId: address.userId,
    },
  ];

  const prepared = await driver.prepareAtomic(
    checks,
    ops,
    'acceptContactIdentityRotationAndDeleteSessions'
  );
  await driver.atomicApply(prepared);
  return replacement;
}

export async function verifyContactIdentityWithDriver(
  driver: LocalStoreDriver,
  address: ProtocolAddress,
  identity: CompositeIdentityV1,
  identityType: IdentityType,
  suppliedCommitment?: Uint8Array
): Promise<ContactIdentityRecord> {
  driver.ensureInitialized?.();
  driver.beforeWrite?.('verifyContactIdentity');
  const { record: existing, token } = await driver.getVersionedContactIdentity(
    address.userId,
    identityType
  );
  if (!existing) throw new Error('Cannot verify an unseen identity');
  const verified = verifyContactIdentityRecord(existing, identity, Date.now(), suppliedCommitment);
  await driver.putContactIdentity(address.userId, identityType, verified, token, 'verify');
  return verified;
}

export async function unverifyContactIdentityWithDriver(
  driver: LocalStoreDriver,
  address: ProtocolAddress,
  identity: CompositeIdentityV1,
  identityType: IdentityType
): Promise<ContactIdentityRecord> {
  driver.ensureInitialized?.();
  driver.beforeWrite?.('unverifyContactIdentity');
  const { record: existing, token } = await driver.getVersionedContactIdentity(
    address.userId,
    identityType
  );
  if (!existing) throw new Error('Cannot clear the verification of an unseen identity');
  const unverified = unverifyContactIdentityRecord(existing, identity, Date.now());
  if (unverified === existing) return existing;
  await driver.putContactIdentity(address.userId, identityType, unverified, token, 'unverify');
  return unverified;
}

export async function isTrustedIdentityWithDriver(
  driver: LocalStoreDriver,
  address: ProtocolAddress,
  identity: CompositeIdentityV1,
  identityType: IdentityType
): Promise<boolean> {
  driver.ensureInitialized?.();
  const { record: saved } = await driver.getVersionedContactIdentity(address.userId, identityType);
  if (saved) validateContactIdentityRecord(saved);
  const status = evaluateContactIdentityCandidate(saved, identity);
  return status !== 'CHANGED' && status !== 'ROLLBACK';
}

/**
 * 2-phase atomic `commitSessionTrust`:
 *   Phase 1 (`prepare`): validates session record, contact identity status,
 *     receive work, builds preconditions + write ops, and lets the driver
 *     pre-compute any async encoding/encryption.
 *   Phase 2 (`atomicApply`): re-checks preconditions and applies all writes
 *     inside the driver's single atomic commit boundary.
 */
export async function commitSessionTrustWithDriver(
  driver: LocalStoreDriver,
  commit: SessionTrustCommit
): Promise<void> {
  driver.ensureInitialized?.();
  driver.beforeWrite?.('commitSessionTrust');
  assertCurrentSessionRecord(commit.record);
  if (commit.receiveWork) {
    assertReceiveWork(commit.receiveWork);
  }

  const { record: existingContact, token: contactToken } = await driver.getVersionedContactIdentity(
    commit.address.userId,
    commit.contactIdentityType
  );
  if (existingContact) validateContactIdentityRecord(existingContact);
  const contactStatus = evaluateContactIdentityCandidate(existingContact, commit.contactIdentity);
  if (contactStatus !== 'NEW' && contactStatus !== 'MATCH') {
    throw new Error(
      `Atomic session/trust commit rejected contact identity status ${contactStatus}`
    );
  }

  const checks: AtomicCheck[] = [
    {
      kind: 'contact-identity-match',
      userId: commit.address.userId,
      identityType: commit.contactIdentityType,
      expectedIdentity: commit.contactIdentity,
      expectedToken: contactToken,
    },
  ];
  const ops: AtomicOp[] = [];

  if (contactStatus === 'NEW') {
    ops.push({
      kind: 'put-contact-identity',
      userId: commit.address.userId,
      identityType: commit.contactIdentityType,
      record: createUnverifiedContactIdentityRecord(commit.contactIdentity, Date.now()),
    });
  }

  ops.push({
    kind: 'put-session',
    address: commit.address,
    contactIdentityType: commit.contactIdentityType,
    record: commit.record,
  });

  if (commit.oneTimePreKeyId !== undefined) {
    checks.push({
      kind: 'ec-one-time-prekey-exists',
      identityType: commit.localIdentityType,
      keyId: commit.oneTimePreKeyId,
    });
    ops.push({
      kind: 'delete-ec-one-time-prekey',
      identityType: commit.localIdentityType,
      keyId: commit.oneTimePreKeyId,
    });
  }

  if (commit.kemOneTimePreKeyId !== undefined) {
    checks.push({
      kind: 'kem-one-time-prekey-exists',
      identityType: commit.localIdentityType,
      keyId: commit.kemOneTimePreKeyId,
    });
    ops.push({
      kind: 'delete-kem-one-time-prekey',
      identityType: commit.localIdentityType,
      keyId: commit.kemOneTimePreKeyId,
    });
  }

  if (commit.kyberPreKeyUse) {
    checks.push({
      kind: 'kyber-prekey-use-valid',
      identityType: commit.localIdentityType,
      kyberPreKeyId: commit.kyberPreKeyUse.kyberPreKeyId,
      kyberPreKeyInstanceId: commit.kyberPreKeyUse.kyberPreKeyInstanceId,
      signedPreKeyId: commit.kyberPreKeyUse.signedPreKeyId,
      baseKeyBytes: commit.kyberPreKeyUse.baseKeyBytes,
    });
    ops.push({
      kind: 'record-kyber-prekey-use',
      identityType: commit.localIdentityType,
      kyberPreKeyId: commit.kyberPreKeyUse.kyberPreKeyId,
      kyberPreKeyInstanceId: commit.kyberPreKeyUse.kyberPreKeyInstanceId,
      signedPreKeyId: commit.kyberPreKeyUse.signedPreKeyId,
      baseKeyBytes: commit.kyberPreKeyUse.baseKeyBytes,
    });
  }

  if (commit.receiveWork) {
    ops.push({
      kind: 'put-receive-work',
      record: commit.receiveWork,
    });
  }

  if (commit.senderKeyHandoffInvalidation) {
    ops.push({
      kind: 'delete-sender-key-handoffs-for-device',
      device: commit.senderKeyHandoffInvalidation,
    });
  }

  const prepared = await driver.prepareAtomic(checks, ops, 'commitSessionTrust');
  await driver.atomicApply(prepared);
}

/**
 * 2-phase atomic `storeSenderKeyRecord` (with optional skipped keys, receive
 * work, and sender-key handoff group invalidation).
 */
export async function storeSenderKeyRecordWithDriver(
  driver: LocalStoreDriver,
  groupId: string,
  userId: string,
  deviceId: number,
  states: SenderKeyState[],
  receive?: SenderKeyReceiveCommit,
  options?: SenderKeyRecordWriteOptions
): Promise<void> {
  driver.ensureInitialized?.();
  driver.beforeWrite?.('storeSenderKeyRecord');
  if (states.length === 0) return;
  if (receive?.work) {
    assertReceiveWork(receive.work);
  }

  const ops: AtomicOp[] = [
    {
      kind: 'put-sender-key-record',
      groupId,
      userId,
      deviceId,
      states,
    },
  ];

  if (receive?.skippedKeys && receive.skippedKeys.keys.length > 0) {
    ops.push({
      kind: 'evict-and-put-skipped-sender-keys',
      groupId,
      userId,
      deviceId,
      maxSkippedKeys: receive.skippedKeys.maxSkippedKeys,
      keys: receive.skippedKeys.keys,
    });
  }

  if (receive?.consumedSkippedKey) {
    ops.push({
      kind: 'delete-skipped-sender-key',
      groupId,
      userId,
      deviceId,
      senderKeyId: receive.consumedSkippedKey.senderKeyId,
      chainIndex: receive.consumedSkippedKey.chainIndex,
    });
  }

  if (receive?.work) {
    ops.push({
      kind: 'put-receive-work',
      record: receive.work,
    });
  }

  if (options?.deleteSenderKeyHandoffs) {
    ops.push({
      kind: 'delete-sender-key-handoffs-for-group',
      groupId,
    });
  }

  const prepared = await driver.prepareAtomic([], ops, 'storeSenderKeyRecord');
  await driver.atomicApply(prepared);
}
