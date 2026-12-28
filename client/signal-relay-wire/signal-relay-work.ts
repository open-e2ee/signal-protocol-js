/**
 * Relay work: the deliveries, retry requests, and receipt sends that the
 * relay starts and that stop() must settle.
 *
 * A relay can wait for a handler, as the hosted transport does for each
 * envelope, or call it without waiting, as the memory and Convex adapters do.
 * In both cases each call runs as one SignalProtocolRelayWork item. At any time an item
 * runs SDK work, or waits in an app hook. stop() stops every item and waits
 * only for the items that run SDK work. It does not wait for time in app
 * hooks, because a hook can itself await stop(), and without async context
 * the SDK cannot tell that call from a call outside the hook.
 *
 * A stopped item may not enter an app hook, and an item that leaves an app
 * hook after stop() starts throws SignalProtocolRelayWorkStopped. So no SDK step after the
 * hook runs, and the relay delivers the envelope again after the next start.
 *
 * An item can hold a lock while it waits in an app hook. So an item that
 * waits for a lock stops waiting when stop() stops it, and throws
 * SignalProtocolRelayWorkStopped.
 */

import type { KeyedLock } from '../../internal/concurrency/keyed-lock';

import { BoundedFanOut } from '../../internal/concurrency/bounded-fan-out';
import type { SignalProtocolClientHooks } from '../contracts/event-hook-types';

/**
 * Thrown in relay work that stop() stopped. The tracker absorbs it, so it
 * never reaches the relay or the app.
 *
 * @internal
 */
export class SignalProtocolRelayWorkStopped extends Error {
  constructor() {
    super('The client stopped during relay work');
    this.name = 'SignalProtocolRelayWorkStopped';
  }
}

/**
 * The relay request bound of one client. A request or a phase that a stop
 * signal ended rejects with SignalProtocolRelayWorkStopped.
 */
export function createSignalProtocolRelayFanOut(): BoundedFanOut {
  return new BoundedFanOut({ stopped: () => new SignalProtocolRelayWorkStopped() });
}

const adapterFanOuts = new WeakMap<object, BoundedFanOut>();

/**
 * The relay request bound of a relay adapter that sends relay requests
 * itself, such as the hosted transport. The client that uses the adapter
 * takes this bound, so the requests of the adapter and of the client share
 * one bound. The adapter sends each relay request of a sealed-sender send
 * under this bound, so the client sends a sealed-sender post to it without a
 * slot.
 */
export function createAdapterSignalProtocolRelayFanOut(adapter: object): BoundedFanOut {
  const fanOut = createSignalProtocolRelayFanOut();
  adapterFanOuts.set(adapter, fanOut);
  return fanOut;
}

/**
 * True when the relay adapter sends its sealed-sender requests under the
 * client's bound. A slot around such a send would wait for a second slot of
 * the same bound.
 */
export function signalRelaySendsSealedUnderItsBound(signalRelay: object): boolean {
  return adapterFanOuts.has(signalRelay);
}

/**
 * The relay request bound of a client: the bound of its relay adapter, or a
 * new bound when the adapter has none.
 */
export function clientSignalProtocolRelayFanOut(signalRelay: object | undefined): BoundedFanOut {
  return (signalRelay === undefined ? undefined : adapterFanOuts.get(signalRelay)) ?? createSignalProtocolRelayFanOut();
}

/** Rethrow a SignalProtocolRelayWorkStopped that a catch-all caught. */
export function rethrowSignalProtocolRelayWorkStopped(error: unknown): void {
  if (error instanceof SignalProtocolRelayWorkStopped) throw error;
}

/**
 * The state of one relay work item: running SDK work, waiting in an app
 * hook, or stopped.
 *
 * @internal
 */
export class SignalProtocolRelayWork {
  private appCalls = 0;
  private readonly stopper = new AbortController();

  constructor(private readonly changed: () => void) {}

  /** Aborts when stop() stops this item. */
  get stopSignal(): AbortSignal {
    return this.stopper.signal;
  }

  /** True while the item waits in an app hook and runs no SDK work. */
  get inApp(): boolean {
    return this.appCalls > 0;
  }

  /** Throw SignalProtocolRelayWorkStopped if stop() stopped this item. */
  proceed(): void {
    if (this.stopper.signal.aborted) throw new SignalProtocolRelayWorkStopped();
  }

  /** Stop the item. Its next SDK step after an app hook throws. */
  stop(): void {
    this.stopper.abort();
  }

  /**
   * Call app code. The item counts as waiting in the app until the call
   * settles. After a stop, the exit throws SignalProtocolRelayWorkStopped in place of the
   * result or the app error, so no SDK step after the call runs.
   */
  async callApp<T>(call: () => T | Promise<T>): Promise<T> {
    this.proceed();
    this.appCalls++;
    this.changed();
    try {
      return await call();
    } finally {
      this.appCalls--;
      this.changed();
      this.proceed();
    }
  }

  /** Hooks that call the app through this item. */
  wrapHooks(hooks: SignalProtocolClientHooks): SignalProtocolClientHooks {
    const wrapped: Record<string, (...args: unknown[]) => Promise<unknown>> = {};
    for (const [name, hook] of Object.entries(hooks)) {
      if (typeof hook !== 'function') continue;
      const call = hook as (...args: unknown[]) => unknown;
      wrapped[name] = (...args) => this.callApp(() => Reflect.apply(call, undefined, args));
    }
    return wrapped as SignalProtocolClientHooks;
  }
}

/**
 * Run a task under a lock. When the stop signal aborts while the task waits
 * for the lock, the wait ends with SignalProtocolRelayWorkStopped, and the task never runs.
 * A task that holds the lock runs on. A task that finds the lock free takes
 * it, also after the abort. Without a signal, this is lock.acquire().
 */
export function acquireUntilStopped<T>(
  lock: KeyedLock,
  key: string,
  task: () => Promise<T>,
  stopSignal?: AbortSignal
): Promise<T> {
  if (!stopSignal) return lock.acquire(key, task);
  return new Promise<T>((resolve, reject) => {
    let waiting = true;
    const abandon = () => {
      if (!waiting) return;
      waiting = false;
      reject(new SignalProtocolRelayWorkStopped());
    };
    lock
      .acquire(key, async () => {
        stopSignal.removeEventListener('abort', abandon);
        // An abandoned wait releases the lock at once.
        if (!waiting) return undefined;
        waiting = false;
        return task();
      })
      .then((result) => resolve(result as T), reject);
    // A free lock ran the task at once, so the wait is over.
    if (!waiting) return;
    if (stopSignal.aborted) abandon();
    else stopSignal.addEventListener('abort', abandon);
  });
}

/**
 * The relay work items in progress.
 *
 * @internal
 */
export class SignalProtocolRelayWorkTracker {
  private readonly items = new Set<SignalProtocolRelayWork>();
  private readonly waiters = new Set<() => void>();
  private stopping = 0;
  private stopper = new AbortController();

  /**
   * Aborts when the next stop() starts to settle. Work that keeps this signal
   * after it ends, such as a retry timer, sees that stop. Each stop gets a
   * new signal for the work that starts after it.
   */
  get stopSignal(): AbortSignal {
    return this.stopper.signal;
  }

  /**
   * Run a task as a relay work item. The task starts at once, before run()
   * returns. While stop() settles, the item starts stopped. A
   * SignalProtocolRelayWorkStopped from the task resolves the returned promise. Other
   * errors reject it.
   */
  async run(task: (work: SignalProtocolRelayWork) => Promise<void>): Promise<void> {
    const work = new SignalProtocolRelayWork(() => this.notify());
    if (this.stopping > 0) work.stop();
    this.items.add(work);
    try {
      await task(work);
    } catch (error) {
      if (!(error instanceof SignalProtocolRelayWorkStopped)) throw error;
    } finally {
      this.items.delete(work);
      this.notify();
    }
  }

  /**
   * Stop every item except the given items, and do not wait. A stopped item
   * that leaves an app hook throws SignalProtocolRelayWorkStopped, so it writes nothing
   * more. Items that start later are not stopped. settle() stops them.
   */
  stopAllExcept(keep: ReadonlySet<SignalProtocolRelayWork>): void {
    for (const work of this.items) {
      if (!keep.has(work)) work.stop();
    }
  }

  /**
   * Stop every item and wait until each item settles or waits in an app hook.
   * Items that start during the wait start stopped, and the wait includes them.
   * Never rejects.
   */
  async settle(): Promise<void> {
    this.stopping++;
    this.stopper.abort();
    try {
      for (const work of this.items) work.stop();
      while (![...this.items].every((work) => work.inApp)) {
        await new Promise<void>((resolve) => this.waiters.add(resolve));
      }
    } finally {
      this.stopping--;
      if (this.stopping === 0) this.stopper = new AbortController();
    }
  }

  private notify(): void {
    const waiters = [...this.waiters];
    this.waiters.clear();
    for (const resolve of waiters) resolve();
  }
}
