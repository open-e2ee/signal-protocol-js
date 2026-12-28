/**
 * Event Hooks System for SignalProtocolClient
 *
 * Re-exports hook types from ./event-hook-types and provides runtime hook
 * dispatch helpers.
 */

export * from './event-hook-types';
import type { HookName, SignalProtocolClientHooks } from './event-hook-types';
import { ReceiveHookTimeout } from '../receive/receive-hook-bound';
import { rethrowSignalProtocolRelayWorkStopped } from '../signal-relay-wire/signal-relay-work';

const HOOK_NAMES = {
  onSessionEstablished: true,
  onSessionDeleted: true,
  onSessionArchived: true,
  onKeyRotated: true,
  onMessageEncrypted: true,
  onMessageDecrypted: true,
  onDecryptionError: true,
  onEncryptionError: true,
  onKeysCleanedUp: true,
  onDelivered: true,
  onSendOutcome: true,
  onRetryTerminal: true,
  onDeliveryError: true,
  onDeliveryRecovered: true,
  onReceiveExpired: true,
  onGroupInitStatus: true,
  onIdentityChanged: true,
  onKeyTransparencyFailure: true,
  onRelayProtocolError: true,
  onReadReceiptReceived: true,
  onViewedReceiptReceived: true,
  onTypingIndicatorReceived: true,
} as const satisfies Record<HookName, true>;

/**
 * Throw for a name that is not a client hook, so that a misspelled or removed
 * hook fails at registration and not silently.
 *
 * @internal
 */
export function assertHookName(name: string): asserts name is HookName {
  if (!Object.prototype.hasOwnProperty.call(HOOK_NAMES, name)) {
    throw new Error(`Unknown Signal Protocol client hook: ${name}`);
  }
}

/**
 * Helper to safely call a hook if it exists
 *
 * Handles both sync and async hooks, and catches any errors
 * to prevent hook failures from affecting core functionality.
 *
 * @internal
 */
export async function callHook<T extends HookName>(
  hooks: SignalProtocolClientHooks | undefined,
  hookName: T,
  ...args: Parameters<NonNullable<SignalProtocolClientHooks[T]>>
): Promise<void> {
  const hook = hooks?.[hookName];
  if (!hook) {
    return;
  }

  try {
    await Promise.resolve(
      Reflect.apply(hook as (...hookArgs: unknown[]) => unknown, undefined, args as unknown[])
    );
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    // The receive hook bound logged its timeout.
    if (error instanceof ReceiveHookTimeout) return;
    // Log hook error but do not let it break core functionality
    console.error(`Hook ${hookName} failed:`, error);
  }
}

/**
 * Hooks that queue each call. A task that holds a lock calls the app through
 * these hooks, and flush() makes the queued calls after the task releases the
 * lock. So a hook can call a client method that takes the same lock.
 *
 * @internal
 */
export function deferHooks(hooks: SignalProtocolClientHooks | undefined): {
  hooks: SignalProtocolClientHooks;
  flush(): Promise<void>;
} {
  const queued: Array<[HookName, unknown[]]> = [];
  const deferred: Record<string, (...args: unknown[]) => void> = {};
  for (const [name, hook] of Object.entries(hooks ?? {})) {
    if (typeof hook !== 'function') continue;
    deferred[name] = (...args) => {
      queued.push([name as HookName, args]);
    };
  }
  const call = callHook as (
    hooks: SignalProtocolClientHooks | undefined,
    hookName: HookName,
    ...args: unknown[]
  ) => Promise<void>;
  return {
    hooks: deferred as SignalProtocolClientHooks,
    async flush() {
      for (let next = queued.shift(); next; next = queued.shift()) {
        await call(hooks, next[0], ...next[1]);
      }
    },
  };
}
