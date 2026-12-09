/**
 * The trust decision for the remote identity of a session, and the commit
 * that stores a session with its trust pin.
 *
 * Every session path asks this decision before it starts, advances, or
 * stores a session: session start from a prekey bundle, encrypt, the
 * PreKeyMessage responder, and decrypt. Each of these paths then stores the
 * session through `commit`.
 *
 * An own device is a device of the local user. Each linked device holds the
 * account identity unchanged (docs/DEVICE_LIFECYCLE.md). So the decision
 * trusts an own device only with the local identity of the same identity
 * type, in both directions. It reads that identity from the store, and it
 * does not read the contact trust state of the store or call
 * `isTrustedIdentity`. A Relay that serves another identity for an own
 * device thus gets no session, no sync copy, and no trust pin for it. The
 * store keeps trust on first use for contacts.
 *
 * The store pins one identity per user and compares each session commit
 * with that pin. An install can hold an own pin that is not the local
 * identity: an earlier release pinned the identity that a Relay served for
 * an own device, or the local identity changed after the pin. That pin
 * would refuse every commit with a real own device. So before it commits a
 * session with an own device, `completeDeferred` replaces such a pin with
 * the local identity. The store replaces it in one write, and the same write
 * deletes the sessions with the own devices, which used the replaced
 * identity. The replacement holds the session lock of each of these
 * sessions, so it runs after the caller released its own session lock.
 *
 * The reference clients make an own-address check in their identity stores
 * too. The protocol library leaves the trust decision to the identity store
 * of the app.
 * - One reference client compares the identity with the own ACI identity
 *   public key when the address names the own ACI, the own PNI, or the own
 *   phone number. It does this before it reads a stored record.
 * - Another compares the identity in constant time with the stored identity
 *   record of its own service ID, and trusts the identity when that record
 *   is missing. Its store does not save a changed identity for its own
 *   service ID, so that record keeps the own identity.
 */

import type { CompositeIdentityV1, IdentityType } from '../../keys';
import { compositeIdentitiesEqual, createCompositeIdentityV1 } from '../../keys/identity';
import { serializeSessionRecord } from '../../local/store/session-codec';
import type { SessionTrustCommit, SignalProtocolLocalStore, TrustDirection } from '../../types';
import type { ProtocolAddress } from '../../types/address';
import { EncryptionError, EncryptionErrorCode } from '../../types/errors';
import type { SessionRecord } from '../../types/session';
import { withSessionLocksOfUser, withUserRecordLock } from './record-locks';
import { commitUnlessWiped } from './wipe-epoch';

/**
 * What a session writer read before its commit. `snapshot` is the serialized
 * record of the commit address at the first read of the caller, or null when
 * the address had no record or is not an own device. `epoch` is the wipe
 * epoch of the store before that read.
 */
export interface SessionRead {
  readonly snapshot: string | null;
  readonly epoch: number;
}

/** A session commit with an own device that waits for the repair of a stale own pin. */
export interface DeferredOwnCommit extends SessionRead {
  readonly commit: SessionTrustCommit;
}

/** The number of times a repair lists and locks the own sessions. */
const OWN_REPAIR_LOCK_ATTEMPTS = 3;

/**
 * True for the SESSION_LOCK_CONTENTION error of `completeDeferred`. A caller
 * passes it on unchanged: the repair changed no pin and no session, and a
 * later attempt can succeed.
 */
export function isSessionLockContention(error: unknown): error is EncryptionError {
  return (
    error instanceof EncryptionError && error.code === EncryptionErrorCode.SESSION_LOCK_CONTENTION
  );
}

/** The serialized record, or null for no record. */
function recordSnapshot(record: SessionRecord | null): string | null {
  return record === null ? null : serializeSessionRecord(record);
}

export class SessionTrust {
  /**
   * @param keyStorage - The store that holds the local identity and the
   *   contact trust state.
   * @param localUserId - Reads the local user ID. Null before the local
   *   identity is set; then no address is an own device.
   */
  constructor(
    private readonly keyStorage: SignalProtocolLocalStore,
    private readonly localUserId: () => string | null
  ) {}

  /**
   * True when a session with `address` may use `identity`.
   *
   * An own device is trusted only with the local identity of
   * `identityType`, compared in constant time. With no local identity of
   * that type, an own device is not trusted. Other addresses use the trust
   * state of the store.
   */
  async isTrusted(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    direction: TrustDirection,
    identityType: IdentityType = 'aci'
  ): Promise<boolean> {
    if (!this.isOwnAddress(address)) {
      return this.keyStorage.isTrustedIdentity(address, identity, direction, identityType);
    }
    return (await this.localIdentityMatching(identity, identityType)) !== null;
  }

  /**
   * The snapshot of `record` for a later `commit` of `address`: the
   * serialized record for an own device, or null for no record. Only a
   * commit with an own device can be deferred, so another address gets null
   * and the call serializes nothing.
   *
   * The caller takes the snapshot at its first read of the record under its
   * session lock, before it changes the record. A writer that takes no
   * session lock, such as a key reset, can then change the record before the
   * deferral, and `completeDeferred` sees that change.
   *
   * @param epoch - The `wipeEpoch` of the store, read before the record. A
   *   commit after a wipe that started after this read writes nothing.
   */
  readSnapshot(address: ProtocolAddress, record: SessionRecord | null, epoch: number): SessionRead {
    return {
      snapshot: this.isOwnAddress(address) ? recordSnapshot(record) : null,
      epoch,
    };
  }

  /**
   * Store a session and its trust pin in one commit of the store.
   *
   * The caller holds the session lock of `commit.address` and asked
   * `isTrusted` before, so the commit of an own device with another identity
   * changes no pin, and the store refuses it. A first session of the
   * address runs under the user lock, after the session lock of the caller.
   * An identity rotation lists the sessions of the user again under the user
   * lock, so a session that a rotation did not lock cannot appear before its
   * write. The store compares the pin and writes the session in one commit,
   * under that lock.
   *
   * For an own device with the local identity, an own pin with another
   * identity must be replaced with the local identity first. The
   * replacement deletes the sessions with every own device, and it must hold
   * the session lock of each. The caller holds only one, so the commit then
   * writes nothing and returns a deferred commit. The caller releases its
   * session lock and gives the deferred commit to `completeDeferred`. The
   * caller decrypted the message or verified the bundle before it asked for
   * the commit, so the replacement occurs only after that check.
   *
   * A wipe of the store after the read of the caller refuses the commit,
   * and the store write then does not start.
   *
   * @param read - The `readSnapshot` of the record that the caller read
   *   first under its session lock. A deferred commit keeps it.
   * @param storedRecord - The record of `commit.address` that the caller read
   *   under its session lock, when it has one. The commit of a contact then
   *   decides from it whether the session is the first one, and it does not
   *   read the record again.
   * @returns Null when the commit is stored, or the deferred commit.
   * @throws {SessionWipedError} When a wipe started after the read.
   */
  async commit(
    commit: SessionTrustCommit,
    read: SessionRead,
    storedRecord?: SessionRecord | null
  ): Promise<DeferredOwnCommit | null> {
    const { address } = commit;
    if (
      this.isOwnAddress(address) &&
      (await this.staleOwnPin(address, commit.contactIdentity, commit.contactIdentityType)) !== null
    ) {
      return { commit, ...read };
    }
    const write = () =>
      commitUnlessWiped(this.keyStorage, read.epoch, () =>
        this.keyStorage.commitSessionTrust(commit)
      );
    if (!(await this.isFirstSession(address, storedRecord))) {
      await write();
      return null;
    }
    await withUserRecordLock(this.keyStorage, address.userId, write);
    return null;
  }

  /**
   * Replace the stale own pin of each deferred commit, and then store each
   * commit, in the order of `deferred`.
   *
   * The call takes the session lock of each own session and of each commit
   * address, in the lexical order of their keys, and then the user lock. A
   * writer that holds one of these session locks thus writes before the
   * replacement deletes its record, or after the commits. The call compares
   * the record of each commit address with the record at the first read of
   * the caller. A change means that another writer stored or deleted the
   * session in between, and the deferred commit then does not apply.
   *
   * The caller holds no session lock and no user lock. Each deferred commit
   * names an own device of the one local user.
   *
   * @throws {EncryptionError} SESSION_LOCK_CONTENTION when a session lock
   *   wait times out or is refused, when the sessions of the user change in
   *   each attempt, or when a record changed. The call then changed no pin
   *   and no session. The session list that finds the lock set can delete a
   *   session row that the store cannot read, as each session list of the
   *   store does.
   * @throws {SessionWipedError} When a wipe started after the read of a
   *   deferred commit. The call then changed no pin and no session.
   */
  async completeDeferred(deferred: readonly DeferredOwnCommit[]): Promise<void> {
    const first = deferred[0];
    if (first === undefined) return;
    const contention = (detail: string, originalError?: unknown): EncryptionError =>
      new EncryptionError(
        `The own sessions could not be locked for an own identity repair: ${detail}`,
        EncryptionErrorCode.SESSION_LOCK_CONTENTION,
        originalError instanceof Error ? { originalError } : undefined
      );
    const completed = await withSessionLocksOfUser(
      this.keyStorage,
      first.commit.address.userId,
      deferred.map(({ commit }) => commit.address),
      OWN_REPAIR_LOCK_ATTEMPTS,
      (error) => contention('a session lock wait failed', error),
      async () => {
        for (const { commit, snapshot } of deferred) {
          if (recordSnapshot(await this.keyStorage.getSessionRecord(commit.address)) !== snapshot) {
            throw contention('a session changed during the wait');
          }
        }
        // All deferred commits come from one read of one caller.
        await commitUnlessWiped(this.keyStorage, first.epoch, async () => {
          for (const { commit } of deferred) {
            await this.replaceStaleOwnPinLocked(
              commit.address,
              commit.contactIdentity,
              commit.contactIdentityType
            );
          }
          for (const { commit } of deferred) {
            await this.keyStorage.commitSessionTrust(commit);
          }
        });
      }
    );
    if (completed === null) throw contention('the sessions changed in each attempt');
  }

  /**
   * True when the store holds no session state of the user under `address`.
   * An identity rotation lists an address only when its record holds such a
   * state. The caller holds the session lock of `address`, so no other
   * writer changes the answer before the commit.
   *
   * `storedRecord` is the record that the caller read under that lock. An
   * own device reads the record again: an own pin replacement in an earlier
   * commit of the same caller deletes the sessions of every own device, so
   * the record that the caller read can be gone.
   */
  private async isFirstSession(
    address: ProtocolAddress,
    storedRecord?: SessionRecord | null
  ): Promise<boolean> {
    const stored =
      storedRecord === undefined || this.isOwnAddress(address)
        ? await this.keyStorage.getSessionRecord(address)
        : storedRecord;
    if (!stored) return true;
    const states = [stored.currentSession, ...Object.values(stored.archivedSessions)];
    return !states.some((state) => state?.remoteAddress?.userId === address.userId);
  }

  private isOwnAddress(address: ProtocolAddress): boolean {
    const localUserId = this.localUserId();
    return localUserId !== null && address.userId === localUserId;
  }

  /** The local identity of `identityType` when it equals `identity`, else null. */
  private async localIdentityMatching(
    identity: CompositeIdentityV1,
    identityType: IdentityType
  ): Promise<CompositeIdentityV1 | null> {
    const local = await this.keyStorage.getIdentityKey(identityType);
    if (local === null) return null;
    const localIdentity = createCompositeIdentityV1(local);
    return compositeIdentitiesEqual(localIdentity, identity) ? localIdentity : null;
  }

  /**
   * The local identity of `identityType` when the own pin holds another
   * identity and `identity` is the local identity, else null.
   */
  private async staleOwnPin(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType: IdentityType
  ): Promise<CompositeIdentityV1 | null> {
    const localIdentity = await this.localIdentityMatching(identity, identityType);
    if (localIdentity === null) return null;
    const pin = await this.keyStorage.getContactIdentity(address, identityType);
    if (pin === null || compositeIdentitiesEqual(pin.identity, localIdentity)) return null;
    return localIdentity;
  }

  /**
   * Replace the own pin of `identityType` with the local identity when the
   * pin is still stale.
   *
   * The caller holds the session lock of each own session and of `address`,
   * and then the user lock. The user lock orders the replacements of one
   * store, so a second commit reads the replaced pin and does not delete the
   * sessions again.
   */
  private async replaceStaleOwnPinLocked(
    address: ProtocolAddress,
    identity: CompositeIdentityV1,
    identityType: IdentityType
  ): Promise<void> {
    const localIdentity = await this.staleOwnPin(address, identity, identityType);
    if (localIdentity === null) return;
    await this.keyStorage.acceptContactIdentityRotationAndDeleteSessions(
      address,
      localIdentity,
      identityType
    );
  }
}
