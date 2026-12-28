/**
 * An in-process lock keyed by an owner object and a string key.
 *
 * Operations with the same owner and key run one at a time in call order.
 * Operations with a different owner or key do not wait for each other. The
 * lock is not reentrant: an operation that takes the same lock again waits
 * for itself and never completes.
 *
 * The lock orders one JavaScript process only. It does not order two browser
 * tabs, two workers, or two processes that share one store.
 */

export {};

export interface KeyedLockOptions {
  /** Max time (ms) a waiter may stay in the queue before rejecting (0 or omitted = unlimited). */
  readonly timeoutMs?: number;
  /** Alias for `timeoutMs`. */
  readonly timeout?: number;
  /** Max queued waiters per key before rejecting immediately (default 1000; Infinity = unlimited). */
  readonly maxPending?: number;
}

export interface KeyedLockAcquireOptions {
  /** Override max queue wait time (ms) for this acquire call (0 = unlimited). */
  readonly timeoutMs?: number;
  /** Alias for `timeoutMs`. */
  readonly timeout?: number;
  /** Override max queued waiters per key for this acquire call. */
  readonly maxPending?: number;
}

interface KeyedLockWaiter {
  run: () => void;
  timer: ReturnType<typeof setTimeout> | null;
  cancelled: boolean;
}

const DEFAULT_MAX_PENDING = 1000;

function normalizeTimeoutMs(value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  return Number.isFinite(value) && value > 0 ? value : 0;
}

function normalizeMaxPending(value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (value === Infinity || (Number.isInteger(value) && value >= 0)) return value;
  return fallback;
}

/**
 * Native ESM in-process keyed mutex with FIFO ordering, queue timeout, and
 * bounded pending queue depth.
 *
 * When a key is free, `acquire()` starts `operation()` synchronously before
 * returning its promise so callers observing lock entry (such as stop-signal
 * wrappers) see immediate acquisition.
 */
export class KeyedLock {
  private readonly queues = new Map<string, KeyedLockWaiter[]>();
  private readonly defaultTimeoutMs: number;
  private readonly defaultMaxPending: number;

  constructor(options?: KeyedLockOptions) {
    this.defaultTimeoutMs = normalizeTimeoutMs(options?.timeoutMs ?? options?.timeout, 0);
    this.defaultMaxPending = normalizeMaxPending(options?.maxPending, DEFAULT_MAX_PENDING);
  }

  /** Whether `key` (or any key, when omitted) currently has an active holder. */
  isBusy(key?: string): boolean {
    return key === undefined ? this.queues.size > 0 : this.queues.has(key);
  }

  /**
   * Run `operation` exclusively under `key`. Rejects if the pending queue
   * already holds `maxPending` waiters or if waiting exceeds `timeoutMs`.
   */
  acquire<T>(
    key: string,
    operation: () => T | Promise<T>,
    options?: KeyedLockAcquireOptions
  ): Promise<T> {
    const timeoutMs = normalizeTimeoutMs(
      options?.timeoutMs ?? options?.timeout,
      this.defaultTimeoutMs
    );
    const maxPending = normalizeMaxPending(options?.maxPending, this.defaultMaxPending);

    return new Promise<T>((resolve, reject) => {
      const finish = (settle: () => void) => {
        const queue = this.queues.get(key);
        let next: KeyedLockWaiter | undefined;
        if (queue) {
          while (queue.length > 0) {
            const candidate = queue.shift()!;
            if (!candidate.cancelled) {
              if (candidate.timer !== null) {
                clearTimeout(candidate.timer);
                candidate.timer = null;
              }
              next = candidate;
              break;
            }
          }
          if (!next) {
            this.queues.delete(key);
          }
        }
        settle();
        if (next) {
          next.run();
        }
      };

      const run = () => {
        let result: Promise<T>;
        try {
          result = Promise.resolve(operation());
        } catch (error) {
          finish(() => reject(error));
          return;
        }
        result.then(
          (value) => finish(() => resolve(value)),
          (error) => finish(() => reject(error))
        );
      };

      const existing = this.queues.get(key);
      if (!existing) {
        this.queues.set(key, []);
        run();
        return;
      }

      if (existing.length >= maxPending) {
        reject(new Error(`Too many pending tasks in queue ${key}`));
        return;
      }

      const waiter: KeyedLockWaiter = {
        run,
        timer: null,
        cancelled: false,
      };
      existing.push(waiter);

      if (timeoutMs > 0) {
        waiter.timer = setTimeout(() => {
          waiter.timer = null;
          if (waiter.cancelled) return;
          waiter.cancelled = true;
          const idx = existing.indexOf(waiter);
          if (idx !== -1) existing.splice(idx, 1);
          reject(new Error(`KeyedLock timed out in queue ${key}`));
        }, timeoutMs);
      }
    });
  }
}

export type KeyedLocks = WeakMap<object, Map<string, Promise<void>>>;

export function createKeyedLocks(): KeyedLocks {
  return new WeakMap();
}

export async function withKeyedLock<T>(
  collections: KeyedLocks,
  owner: object,
  key: string,
  operation: () => Promise<T>
): Promise<T> {
  let locks = collections.get(owner);
  if (!locks) {
    locks = new Map();
    collections.set(owner, locks);
  }
  const previous = locks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  locks.set(key, current);
  await previous.catch(() => undefined);
  try {
    return await operation();
  } finally {
    release();
    if (locks.get(key) === current) locks.delete(key);
    if (locks.size === 0) collections.delete(owner);
  }
}
