/**
 * Abort-aware sleep helper for media transfer retry backoff.
 */
export function sleepWithAbort(
  ms: number,
  signal: AbortSignal | undefined,
  onAbort: () => void,
): Promise<void> {
  onAbort();
  if (ms <= 0) return Promise.resolve();
  return new Promise<void>((resolve, reject) => {
    const abortHandler = () => {
      clearTimeout(timer);
      try {
        onAbort();
        resolve();
      } catch (error) {
        reject(error);
      }
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", abortHandler);
      try {
        onAbort();
        resolve();
      } catch (error) {
        reject(error);
      }
    }, ms);
    signal?.addEventListener("abort", abortHandler, { once: true });
  });
}
