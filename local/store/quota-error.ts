import { StorageQuotaExceededError } from '../../types';

/**
 * Detects browser / WebStorage / IndexedDB / OPFS quota-exceeded errors.
 */
export function isQuotaExceededError(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { name?: unknown }).name === 'QuotaExceededError'
  );
}

export function mapQuotaFailure(operation: string, error: unknown): unknown {
  if (error instanceof StorageQuotaExceededError) {
    return new StorageQuotaExceededError(operation, error.originalError);
  }
  if (!isQuotaExceededError(error)) return error;
  // The failure is Error-shaped by the name check above, but not always
  // instanceof Error: Node's DOMException or platform errors may not extend Error.
  return new StorageQuotaExceededError(operation, error as Error);
}

/**
 * Rebinds every method on `store`'s prototype chain so a `QuotaExceededError`
 * crosses the adapter boundary as a typed `StorageQuotaExceededError`.
 */
export function mapQuotaFailuresAtBoundary(store: object): void {
  const methods = new Map<string, (this: unknown, ...args: unknown[]) => unknown>();
  for (
    let prototype: object | null = Object.getPrototypeOf(store) as object | null;
    prototype !== null && prototype !== Object.prototype;
    prototype = Object.getPrototypeOf(prototype) as object | null
  ) {
    for (const name of Object.getOwnPropertyNames(prototype)) {
      if (name === 'constructor' || methods.has(name)) continue;
      const descriptor = Object.getOwnPropertyDescriptor(prototype, name);
      if (typeof descriptor?.value !== 'function') continue;
      methods.set(name, descriptor.value as (this: unknown, ...args: unknown[]) => unknown);
    }
  }
  for (const [name, method] of methods) {
    (store as Record<string, unknown>)[name] = function mapped(
      this: unknown,
      ...args: unknown[]
    ): unknown {
      let result: unknown;
      try {
        result = method.apply(this, args);
      } catch (error) {
        throw mapQuotaFailure(name, error);
      }
      if (
        result !== null &&
        typeof result === 'object' &&
        typeof (result as { then?: unknown }).then === 'function'
      ) {
        return Promise.resolve(result).catch((error: unknown) => {
          throw mapQuotaFailure(name, error);
        });
      }
      return result;
    };
  }
}
