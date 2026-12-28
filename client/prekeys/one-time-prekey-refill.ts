/**
 * One-time prekey refill
 *
 * One owner for the refill decision and the fresh batch. The rotation core
 * (background and headless rotation) and the server sync path call this
 * function with the server counts they already hold, so neither keeps its own
 * copy of the rules:
 *
 * - The EC set and the KEM set are checked against the threshold separately.
 * - A set is marked replaced only when this call makes a new batch of that
 *   type. Retained keys stay decrypt-only until the maintenance store culls
 *   them after the grace period.
 * - Each batch starts at the highest local ID of its type plus one. The local
 *   read includes retained replaced keys, so a fresh batch never reuses an ID
 *   whose private key a peer may still address.
 *
 * The caller publishes the returned uploads. This module makes no relay call.
 */

import { defaultSignalProtocolLogger, type Logger } from '../../logger';
import type { SignalProtocolLocalStore } from '../../types';
import { ONE_TIME_PREKEY_BATCH_SIZE } from '../../types';
import type { IdentityType } from '../../keys/types';
import type { PreKeyUpload } from '../../remote/signal-relay/types';
import { generateEcOneTimePreKeys, generateKemOneTimePreKeys } from '../../keys';
import type { PreKeyMaintenanceStore } from '../config';

/**
 * Internal test-harness override for the one-time prekey batch size.
 * Production builds never set this symbol, so production always uses
 * `ONE_TIME_PREKEY_BATCH_SIZE` (100).
 */
const TEST_ONE_TIME_PREKEY_BATCH_SIZE_SYMBOL = Symbol.for(
  '@open-e2ee/signal-protocol-sdk/test-one-time-prekey-batch-size'
);

function effectiveOneTimePreKeyBatchSize(): number {
  const override = (globalThis as Record<PropertyKey, unknown>)[
    TEST_ONE_TIME_PREKEY_BATCH_SIZE_SYMBOL
  ];
  if (
    typeof override === 'number' &&
    Number.isInteger(override) &&
    override >= 1 &&
    override <= ONE_TIME_PREKEY_BATCH_SIZE
  ) {
    return override;
  }
  return ONE_TIME_PREKEY_BATCH_SIZE;
}

/**
 * Minimum one-time prekeys before a refill starts.
 * When a server count drops below this threshold, the client generates and
 * uploads a new batch of that type.
 */
export const MIN_PREKEY_REPLENISHMENT_THRESHOLD = 10;

export interface OneTimePreKeyRefillInput {
  storage: SignalProtocolLocalStore;
  identityType: IdentityType;
  /** Server count of unconsumed EC one-time prekeys. */
  serverEcCount: number;
  /** Server count of unconsumed KEM one-time prekeys. */
  serverKemCount: number;
  threshold?: number;
  preKeyMaintenance?: PreKeyMaintenanceStore;
  logger?: Required<Logger>;
}

export interface OneTimePreKeyRefill {
  /** Public halves of every fresh key, in generation order: EC first, then KEM. */
  uploads: PreKeyUpload[];
  ecGenerated: number;
  kemGenerated: number;
}

/**
 * The first ID of a fresh one-time batch: the highest retained ID of its type
 * plus one, or 0 when none is retained.
 */
export function nextOneTimePreKeyId(retained: readonly { keyId: number }[]): number {
  return retained.reduce((max, key) => Math.max(max, key.keyId), -1) + 1;
}

const OTK_HIGH_WATER_KEY_PREFIX = 'signal:otk-high-water:v1';

async function readOtkHighWater(
  storage: SignalProtocolLocalStore,
  identityType: IdentityType,
  kind: 'ec' | 'kem'
): Promise<number> {
  if (typeof storage.getMetadata !== 'function') return -1;
  const raw = await storage.getMetadata(`${OTK_HIGH_WATER_KEY_PREFIX}:${identityType}:${kind}`);
  if (raw === null || raw === undefined) return -1;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : -1;
}

async function writeOtkHighWater(
  storage: SignalProtocolLocalStore,
  identityType: IdentityType,
  kind: 'ec' | 'kem',
  highWater: number
): Promise<void> {
  if (typeof storage.setMetadata !== 'function') return;
  await storage.setMetadata(`${OTK_HIGH_WATER_KEY_PREFIX}:${identityType}:${kind}`, String(highWater));
}

/**
 * Generate and store the one-time prekey batches that the server counts call
 * for, and return their public halves for the caller's publication.
 */
export async function refillOneTimePreKeys(
  input: OneTimePreKeyRefillInput
): Promise<OneTimePreKeyRefill> {
  const {
    storage,
    identityType,
    serverEcCount,
    serverKemCount,
    threshold = MIN_PREKEY_REPLENISHMENT_THRESHOLD,
    preKeyMaintenance,
    logger = defaultSignalProtocolLogger,
  } = input;
  const uploads: PreKeyUpload[] = [];
  let ecGenerated = 0;
  let kemGenerated = 0;

  const batchSize = effectiveOneTimePreKeyBatchSize();

  if (serverEcCount < threshold) {
    await preKeyMaintenance?.markEcOneTimePreKeysReplaced(identityType);
    const retainedStart = nextOneTimePreKeyId(await storage.getEcOneTimePreKeys(identityType));
    const hwm = await readOtkHighWater(storage, identityType, 'ec');
    const startId = Math.max(retainedStart, hwm + 1);
    const batch = await generateEcOneTimePreKeys(batchSize, startId);
    await storage.storeEcOneTimePreKeys(batch, identityType);
    if (batch.length > 0) {
      await writeOtkHighWater(storage, identityType, 'ec', batch[batch.length - 1]!.keyId);
    }
    uploads.push(
      ...batch.map((key) => ({
        type: 'ecPreKey' as const,
        keyId: key.keyId,
        publicKey: key.publicKey as string,
      }))
    );
    ecGenerated = batch.length;
    logger.debug('Generated fresh EC one-time prekeys', {
      category: 'E2EE',
      data: { identityType, count: batch.length, startId, serverEcCount, threshold },
    });
  }

  if (serverKemCount < threshold) {
    const identityKey = await storage.getIdentityKey(identityType);
    if (!identityKey) {
      throw new Error(`Identity key missing, cannot sign KEM one-time prekeys (${identityType})`);
    }
    await preKeyMaintenance?.markKyberOneTimePreKeysReplaced(identityType);
    const retainedStart = nextOneTimePreKeyId(await storage.getKemOneTimePreKeys(identityType));
    const hwm = await readOtkHighWater(storage, identityType, 'kem');
    const startId = Math.max(retainedStart, hwm + 1);
    const batch = await generateKemOneTimePreKeys(identityKey, batchSize, startId);
    await storage.storeKemOneTimePreKeys(batch, identityType);
    if (batch.length > 0) {
      await writeOtkHighWater(storage, identityType, 'kem', batch[batch.length - 1]!.keyId);
    }
    uploads.push(
      ...batch.map((key) => ({
        type: 'kemOneTimePreKey' as const,
        keyId: key.keyId,
        publicKey: key.publicKey as string,
        signature: key.signature as string,
      }))
    );
    kemGenerated = batch.length;
    logger.debug('Generated fresh KEM one-time prekeys', {
      category: 'E2EE',
      data: { identityType, count: batch.length, startId, serverKemCount, threshold },
    });
  }

  return { uploads, ecGenerated, kemGenerated };
}
