/**
 * @deprecated Internal server-clock helper subpath. This subpath is removed in v16.0.0.
 */

let serverOffsetMs = 0;
let hasServerOffset = false;
const MAX_TRUSTED_SKEW_MS = 24 * 60 * 60 * 1000;

export interface ServerClockSampleOptions {
  /**
   * `'live'` (default) records a live server response timestamp (may adjust
   * clock offset in either direction up to 24h).
   * `'envelope'` marks a stored envelope's server timestamp, which can lag
   * behind live server time due to offline queue delay and therefore only
   * advances the estimated server clock forward (never pulls it backward).
   */
  source?: 'live' | 'envelope';
}

export function recordServerClockSample(
  serverTimestamp: number | null | undefined,
  observedLocalTime: number = Date.now(),
  options?: ServerClockSampleOptions
): void {
  if (
    typeof serverTimestamp !== 'number' ||
    !Number.isFinite(serverTimestamp) ||
    serverTimestamp <= 0 ||
    typeof observedLocalTime !== 'number' ||
    !Number.isFinite(observedLocalTime) ||
    observedLocalTime <= 0
  ) {
    return;
  }

  const candidateOffset = serverTimestamp - observedLocalTime;
  if (Math.abs(candidateOffset) > MAX_TRUSTED_SKEW_MS) {
    return;
  }

  if (options?.source === 'envelope') {
    const baseline = hasServerOffset ? serverOffsetMs : 0;
    if (candidateOffset <= baseline) {
      return;
    }
  }

  serverOffsetMs = candidateOffset;
  hasServerOffset = true;
}

export function estimateServerTimestamp(localTime: number = Date.now()): number {
  return localTime + (hasServerOffset ? serverOffsetMs : 0);
}

/**
 * Clear the learned server-clock offset.
 *
 * Call this when account or relay state is reset so a later session does not
 * reuse a sample from the previous lifecycle.
 */
export function resetServerClock(): void {
  serverOffsetMs = 0;
  hasServerOffset = false;
}
