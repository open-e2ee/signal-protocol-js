/**
 * Single-Flight Hook
 *
 * Wraps an async function so only one call runs at a time.
 * If called while in-flight, queues the latest call (drops intermediate ones).
 *
 * This prevents request spam during rapid state changes like network reconnects,
 * where the WebSocket might connect/disconnect multiple times in quick succession.
 *
 * @example
 * ```typescript
 * const removeDevice = useSingleFlight(useMutation(api.signal.devices.removeDevice));
 *
 * // Even if called rapidly, only one request is in-flight at a time
 * removeDevice({ deviceId: 2 });
 * removeDevice({ deviceId: 2 }); // Queued, replaces any previous queued call
 * removeDevice({ deviceId: 2 }); // Replaces the previous queued call
 * ```
 */

import { useCallback, useRef } from 'react';

/**
 * Wraps an async function so only one call runs at a time.
 * If called while in-flight, queues the latest call (drops intermediate ones).
 *
 * @param fn - Async function to wrap
 * @returns Wrapped function with single-flight behavior
 */
export {};
export function useSingleFlight<Args extends unknown[], Result>(
  fn: (...args: Args) => Promise<Result>
): (...args: Args) => Promise<Result> {
  const flightStatus = useRef({
    inFlight: false,
    upNext: null as null | {
      waiters: Array<{
        resolve: (value: Result) => void;
        reject: (error: unknown) => void;
      }>;
      args: Args;
    },
  });

  return useCallback(
    (...args: Args): Promise<Result> => {
      if (flightStatus.current.inFlight) {
        // Already in-flight: coalesce all queued callers onto the latest queued
        // arguments so superseded callers settle instead of hanging forever.
        return new Promise((resolve, reject) => {
          const existing = flightStatus.current.upNext;
          if (existing) {
            existing.args = args;
            existing.waiters.push({ resolve, reject });
          } else {
            flightStatus.current.upNext = {
              args,
              waiters: [{ resolve, reject }],
            };
          }
        });
      }

      flightStatus.current.inFlight = true;
      let firstReq: Promise<Result>;
      try {
        firstReq = Promise.resolve(fn(...args));
      } catch (error) {
        firstReq = Promise.reject(error);
      }

      void (async () => {
        try {
          await firstReq;
        } catch {
          // If it failed, continue to next request
        }

        // Process queued request (if any)
        while (flightStatus.current.upNext) {
          const cur = flightStatus.current.upNext;
          flightStatus.current.upNext = null;
          try {
            const result = await fn(...cur.args);
            for (const waiter of cur.waiters) {
              waiter.resolve(result);
            }
          } catch (error) {
            for (const waiter of cur.waiters) {
              waiter.reject(error);
            }
          }
        }

        flightStatus.current.inFlight = false;
      })();

      return firstReq;
    },
    [fn]
  );
}
