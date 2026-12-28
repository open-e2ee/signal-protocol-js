/**
 * Barrier-safe bounded-concurrency lane runner for independent conversations.
 *
 * Contiguous runs of items with non-null lane keys are grouped by lane: items
 * in the same lane execute strictly sequentially in arrival order, while
 * distinct lanes run concurrently up to `maxConcurrency`. An item whose
 * `laneOf(item)` returns `null` acts as an ordering barrier: all preceding
 * lanes drain before it runs sequentially.
 */

const DEFAULT_MAX_CONCURRENT_LANES = 4;

export async function runConversationLanes<T>(
  items: readonly T[],
  laneOf: (item: T) => string | null,
  visit: (item: T) => Promise<void>,
  maxConcurrency: number = DEFAULT_MAX_CONCURRENT_LANES
): Promise<void> {
  if (items.length === 0) return;
  if (items.length === 1) {
    await visit(items[0]!);
    return;
  }

  let wave = new Map<string, T[]>();

  const flushWave = async () => {
    if (wave.size === 0) return;
    const lanes = Array.from(wave.values());
    wave = new Map();
    if (lanes.length === 1) {
      for (const item of lanes[0]!) await visit(item);
      return;
    }
    const workerCount = Math.min(Math.max(1, maxConcurrency), lanes.length);
    let nextLane = 0;
    let firstError: unknown;
    let hasError = false;

    const worker = async () => {
      while (!hasError) {
        const index = nextLane++;
        if (index >= lanes.length) return;
        for (const item of lanes[index]!) {
          if (hasError) return;
          try {
            await visit(item);
          } catch (error) {
            if (!hasError) {
              hasError = true;
              firstError = error;
            }
            return;
          }
        }
      }
    };

    await Promise.all(Array.from({ length: workerCount }, () => worker()));
    if (hasError) throw firstError;
  };

  for (const item of items) {
    const lane = laneOf(item);
    if (lane === null) {
      await flushWave();
      await visit(item);
      continue;
    }
    let bucket = wave.get(lane);
    if (!bucket) {
      bucket = [];
      wave.set(lane, bucket);
    }
    bucket.push(item);
  }
  await flushWave();
}
