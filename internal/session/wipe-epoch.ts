/**
 * The wipe epoch of a store: it keeps a session writer from writing back
 * state that a wipe of the store deleted.
 *
 * A session writer reads under its session lock, waits for a crypto call, a
 * trust decision, or a network call, and then commits. A wipe takes no
 * session lock. So without a guard, a commit after the wait could put a
 * session or a trust pin back into the store after the wipe deleted it.
 *
 * - A wipe runs through `runWipe`. It increases the epoch and marks the
 *   wipe as in progress in one synchronous step, waits for the commits in
 *   flight, and runs its deletes. When the deletes settle, it increases the
 *   epoch again and ends the wipe.
 * - A session writer reads `wipeEpoch` before its first read, and commits
 *   through `commitUnlessWiped`. That call refuses the commit while a wipe
 *   is in progress or when the epoch changed after the read. Else it starts
 *   the commit and records it as in flight, in the same synchronous step as
 *   the compare. So a wipe either waits for the commit, or the commit sees
 *   the wipe.
 * - A store-only read-modify-write under the record locks runs through
 *   `writeAfterWipes`. It waits for each wipe in progress to end, and then
 *   runs in flight. It reads after the wipe, so it writes nothing that the
 *   wipe deleted.
 *
 * A commit in flight holds each lock that it needs before it registers, and
 * it does not wait for a lock or for a wipe. So the wait of a wipe ends when
 * the work that was in flight at its start ends.
 *
 * The state is in memory, for each store object. It does not cover two store
 * objects on one database, or an application that calls the store directly.
 */

import { EncryptionError, EncryptionErrorCode } from '../../types/errors';

interface WipeState {
  epoch: number;
  wiping: number;
  readonly inFlight: Set<Promise<unknown>>;
  /** Resolves when the last wipe in progress ends. */
  wipesEnded: Promise<void> | null;
  endWipes: (() => void) | null;
}

const states = new WeakMap<object, WipeState>();

function stateOf(store: object): WipeState {
  let state = states.get(store);
  if (state === undefined) {
    state = {
      epoch: 0,
      wiping: 0,
      inFlight: new Set(),
      wipesEnded: null,
      endWipes: null,
    };
    states.set(store, state);
  }
  return state;
}

/**
 * The error of a session commit that a wipe refused. It is SESSION_NOT_FOUND,
 * the code that the same call gets when it starts after the wipe: the session
 * that the call read is gone.
 */
export class SessionWipedError extends EncryptionError {
  constructor() {
    super(
      'The store was wiped after the session was read; nothing was written',
      EncryptionErrorCode.SESSION_NOT_FOUND
    );
  }
}

/** The epoch that a session writer reads before its first read. */
export function wipeEpoch(store: object): number {
  return stateOf(store).epoch;
}

function track<T>(state: WipeState, write: () => Promise<T>): Promise<T> {
  const pending = write();
  state.inFlight.add(pending);
  const remove = () => state.inFlight.delete(pending);
  pending.then(remove, remove);
  return pending;
}

/**
 * Run `write` when no wipe started after the read of `epoch` and no wipe is
 * in progress. The compare and the start of `write` are one synchronous step.
 *
 * @throws {SessionWipedError} When a wipe refused the commit. `write` did not
 *   start.
 */
export function commitUnlessWiped<T>(
  store: object,
  epoch: number,
  write: () => Promise<T>
): Promise<T> {
  const state = stateOf(store);
  if (state.wiping > 0 || state.epoch !== epoch) return Promise.reject(new SessionWipedError());
  return track(state, write);
}

/**
 * Run a store-only read-modify-write after each wipe in progress ends. The
 * caller holds each record lock that `write` needs, and `write` takes no lock.
 */
export async function writeAfterWipes<T>(store: object, write: () => Promise<T>): Promise<T> {
  const state = stateOf(store);
  while (state.wiping > 0 && state.wipesEnded !== null) await state.wipesEnded;
  return track(state, write);
}

/**
 * Run the deletes of a wipe. A commit that started before the wipe settles
 * before the first delete; a commit that read before the end of the wipe is
 * refused.
 */
export async function runWipe<T>(store: object, deletes: () => Promise<T>): Promise<T> {
  const state = stateOf(store);
  state.epoch++;
  if (state.wiping++ === 0) {
    state.wipesEnded = new Promise<void>((resolve) => {
      state.endWipes = resolve;
    });
  }
  try {
    while (state.inFlight.size > 0) {
      await Promise.allSettled([...state.inFlight]);
    }
    return await deletes();
  } finally {
    state.epoch++;
    if (--state.wiping === 0) {
      state.endWipes?.();
      state.wipesEnded = null;
      state.endWipes = null;
    }
  }
}

/** True for the error of a commit that a wipe refused. */
export function isSessionWiped(error: unknown): error is SessionWipedError {
  return error instanceof SessionWipedError;
}
