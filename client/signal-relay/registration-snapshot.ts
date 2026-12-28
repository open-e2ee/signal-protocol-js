import {
  generateEcOneTimePreKeys,
  generateEcSignedPreKey,
  generateKemOneTimePreKeys,
  generateKyberLastResortPreKey,
} from '../../keys';
import type { CompositeIdentityV1 } from '../../keys/types';
import type { PublicKey, Signature } from '../../keys/branded';
import { createCompositeIdentityV1 } from '../../keys/identity';
import { PREKEY_ALGORITHM_X25519, verifyMlKem1024PreKey, verifyPreKeySignature } from '../../keys/prekey-signature';
import { createKeyedLocks, withKeyedLock } from '../../internal/concurrency/keyed-lock';
import { originLockScope, withOriginLock } from '../../internal/concurrency/origin-lock';
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  sha256,
  stringToBytes,
} from '../../internal/crypto';
import type { SignalProtocolLocalStore, Base64 } from '../../types';
import { nextOneTimePreKeyId } from '../prekeys/one-time-prekey-refill';
import {
  deleteHostedStoreRecord,
  hostedStoreRecordKey,
  readHostedStoreRecord,
  writeHostedStoreRecord,
  type HostedStoreRecordKey,
  type HostedStoreRecordPrefix,
} from './hosted-store-records';
import { lengthPrefixed } from './provisioning/hosted-registration-material';
import type { HostedSignalProtocolRelayRegistrationPreKey, HostedSignalProtocolRelayRegistrationPreKeys } from './hosted-types';

export const REGISTRATION_SNAPSHOT_METADATA_PREFIX: HostedStoreRecordPrefix = {
  current: 'signalRelay.registrationSnapshot.v2:',
  earlier: 'hostedRelay.registrationSnapshot.v1:',
};

/** The pending snapshot of a re-registration that the Relay has not confirmed. */
const REREGISTRATION_SNAPSHOT_METADATA_PREFIX: HostedStoreRecordPrefix = {
  current: 'signalRelay.reregistrationSnapshot.v2:',
  earlier: 'hostedRelay.reregistrationSnapshot.v1:',
};

const HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT = 10;


interface StoredHostedRegistrationPreKey {
  algorithm: HostedSignalProtocolRelayRegistrationPreKey['algorithm'];
  keyId: number;
  publicKey: Base64;
  signature?: Base64;
}


interface StoredHostedRegistrationSnapshot {
  operationId: Base64;
  registrationId: number;
  signalIdentity: CompositeIdentityV1;
  oneTimePreKeys: StoredHostedRegistrationPreKey[];
  signedPreKeys: StoredHostedRegistrationPreKey[];
}


function uint32be(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new Error(
      'Signal Protocol Relay prekey ID must be an unsigned 32-bit integer',
    );
  }
  return new Uint8Array([value >>> 24, value >>> 16, value >>> 8, value]);
}


async function deriveHostedRegistrationOperationId(
  identity: CompositeIdentityV1,
  registrationId: number,
  prekeys: HostedSignalProtocolRelayRegistrationPreKeys,
): Promise<string> {
  const entries = [
    ...prekeys.signedPreKeys.map((prekey) => ({ ...prekey, kind: 1 })),
    ...prekeys.oneTimePreKeys.map((prekey) => ({ ...prekey, kind: 2 })),
  ].sort((left, right) => {
    const leftIdentifier = `${left.kind}:${left.algorithm}:${left.keyId}`;
    const rightIdentifier = `${right.kind}:${right.algorithm}:${right.keyId}`;
    return leftIdentifier < rightIdentifier
      ? -1
      : leftIdentifier > rightIdentifier
        ? 1
        : 0;
  });
  const material = entries.flatMap((prekey) => [
    new Uint8Array([prekey.kind, prekey.algorithm === 'ec-x25519' ? 1 : 10]),
    uint32be(prekey.keyId),
    lengthPrefixed(prekey.publicKey),
    lengthPrefixed(prekey.signature ?? new Uint8Array()),
  ]);
  const encodedIdentity = concatBytes(
    new Uint8Array([1, 1]),
    base64ToBytes(identity.x25519PublicKey),
    new Uint8Array([2]),
    base64ToBytes(identity.ed25519PublicKey),
  );
  return bytesToBase64(
    await sha256(
      concatBytes(
        stringToBytes('OpenE2EE Relay hosted registration operation v1\0'),
        uint32be(registrationId),
        lengthPrefixed(encodedIdentity),
        ...material,
      ),
    ),
  );
}


function encodeRegistrationPreKey(
  prekey: HostedSignalProtocolRelayRegistrationPreKey,
): StoredHostedRegistrationPreKey {
  return {
    algorithm: prekey.algorithm,
    keyId: prekey.keyId,
    publicKey: bytesToBase64(prekey.publicKey),
    ...(prekey.signature === undefined
      ? {}
      : { signature: bytesToBase64(prekey.signature) }),
  };
}


function decodeRegistrationPreKey(
  value: unknown,
  kind: 'one-time' | 'signed',
): HostedSignalProtocolRelayRegistrationPreKey {
  if (
    typeof value !== 'object' ||
    value === null ||
    !('algorithm' in value) ||
    !('keyId' in value) ||
    !('publicKey' in value) ||
    (value.algorithm !== 'ec-x25519' &&
      value.algorithm !== 'kem-ml-kem-1024') ||
    !Number.isSafeInteger(value.keyId) ||
    (value.keyId as number) < 0 ||
    (value.keyId as number) > 0xffff_ffff ||
    typeof value.publicKey !== 'string' ||
    !('signature' in value || kind === 'one-time') ||
    ('signature' in value && typeof value.signature !== 'string')
  ) {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  const publicKey = base64ToBytes(value.publicKey as Base64);
  const signature =
    'signature' in value ? base64ToBytes(value.signature as Base64) : undefined;
  if (
    publicKey.length === 0 ||
    publicKey.length > 4 * 1024 ||
    (signature !== undefined && signature.length !== 64) ||
    (kind === 'signed' && signature === undefined) ||
    (kind === 'one-time' &&
      value.algorithm === 'kem-ml-kem-1024' &&
      signature === undefined) ||
    (kind === 'one-time' &&
      value.algorithm === 'ec-x25519' &&
      signature !== undefined)
  ) {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  return {
    algorithm: value.algorithm,
    keyId: value.keyId as number,
    publicKey,
    ...(signature === undefined ? {} : { signature }),
  };
}


async function decodeRegistrationSnapshot(
  value: string,
  identity: CompositeIdentityV1,
  registrationId: number,
): Promise<{
  operationId: string;
  registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
}> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    !('operationId' in parsed) ||
    !('registrationId' in parsed) ||
    !('signalIdentity' in parsed) ||
    !('oneTimePreKeys' in parsed) ||
    !('signedPreKeys' in parsed) ||
    typeof parsed.operationId !== 'string' ||
    parsed.registrationId !== registrationId ||
    typeof parsed.signalIdentity !== 'object' ||
    parsed.signalIdentity === null ||
    !('version' in parsed.signalIdentity) ||
    parsed.signalIdentity.version !== identity.version ||
    !('x25519PublicKey' in parsed.signalIdentity) ||
    parsed.signalIdentity.x25519PublicKey !== identity.x25519PublicKey ||
    !('ed25519PublicKey' in parsed.signalIdentity) ||
    parsed.signalIdentity.ed25519PublicKey !== identity.ed25519PublicKey ||
    !Array.isArray(parsed.oneTimePreKeys) ||
    !Array.isArray(parsed.signedPreKeys) ||
    parsed.oneTimePreKeys.length === 0 ||
    parsed.oneTimePreKeys.length > 200 ||
    parsed.signedPreKeys.length !== 2 ||
    base64ToBytes(parsed.operationId as Base64).length !== 32
  ) {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  const registrationPreKeys = {
    oneTimePreKeys: parsed.oneTimePreKeys.map((prekey) =>
      decodeRegistrationPreKey(prekey, 'one-time'),
    ),
    signedPreKeys: parsed.signedPreKeys.map((prekey) =>
      decodeRegistrationPreKey(prekey, 'signed'),
    ),
  };
  const operationId = await deriveHostedRegistrationOperationId(
    identity,
    registrationId,
    registrationPreKeys,
  );
  if (operationId !== parsed.operationId) {
    throw new Error('Stored Signal Protocol Relay registration snapshot is invalid');
  }
  return { operationId, registrationPreKeys };
}


export type StoredIdentityKeyPair = NonNullable<
  Awaited<ReturnType<SignalProtocolLocalStore['getIdentityKey']>>
>;


export interface HostedRegistrationSnapshot {
  operationId: string;
  registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
}


export async function registrationSnapshotMetadataKey(
  prefix: HostedStoreRecordPrefix,
  publishableKey: string,
  identity: CompositeIdentityV1,
  registrationId: number,
): Promise<HostedStoreRecordKey> {
  return hostedStoreRecordKey(
    prefix,
    bytesToBase64(
      await sha256(
        concatBytes(
          stringToBytes(publishableKey),
          new Uint8Array([0]),
          uint32be(registrationId),
          base64ToBytes(identity.x25519PublicKey),
          base64ToBytes(identity.ed25519PublicKey),
        ),
      ),
    ),
  );
}


/** Derives the operation ID of a prekey set and stores the set under `metadataKey`. */
async function storeRegistrationSnapshot(
  storage: SignalProtocolLocalStore,
  metadataKey: HostedStoreRecordKey,
  identity: CompositeIdentityV1,
  registrationId: number,
  registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys,
): Promise<HostedRegistrationSnapshot> {
  const operationId = await deriveHostedRegistrationOperationId(
    identity,
    registrationId,
    registrationPreKeys,
  );
  const snapshot: StoredHostedRegistrationSnapshot = {
    operationId: operationId as Base64,
    registrationId,
    signalIdentity: identity,
    oneTimePreKeys: registrationPreKeys.oneTimePreKeys.map(
      encodeRegistrationPreKey,
    ),
    signedPreKeys: registrationPreKeys.signedPreKeys.map(
      encodeRegistrationPreKey,
    ),
  };
  await writeHostedStoreRecord(storage, metadataKey, JSON.stringify(snapshot));
  return { operationId, registrationPreKeys };
}


const HOSTED_BOOTSTRAP_LOCKS = createKeyedLocks();

const HOSTED_BOOTSTRAP_STORE_IDENTITY_OWNER = {};


function readHostedStoreIdentity(storage: SignalProtocolLocalStore): string | null {
  const identity: unknown = Reflect.get(storage, 'storeIdentity');
  return typeof identity === 'string' && identity.length > 0 ? identity : null;
}


export function withHostedBootstrapLock<T>(
  storage: SignalProtocolLocalStore,
  operation: () => Promise<T>,
): Promise<T> {
  const scope = originLockScope(storage);
  if (scope !== null) {
    return withOriginLock(`open-e2ee:hosted-bootstrap:${scope}`, operation);
  }
  const storeIdentity = readHostedStoreIdentity(storage);
  if (storeIdentity !== null) {
    return withKeyedLock(
      HOSTED_BOOTSTRAP_LOCKS,
      HOSTED_BOOTSTRAP_STORE_IDENTITY_OWNER,
      storeIdentity,
      operation,
    );
  }
  return withKeyedLock(HOSTED_BOOTSTRAP_LOCKS, storage, 'bootstrap', operation);
}


async function verifyHostedEcSignedPreKeySignature(
  identity: CompositeIdentityV1,
  keyId: number,
  publicKey: PublicKey | Uint8Array,
  signature: Signature,
): Promise<boolean> {
  try {
    return await verifyPreKeySignature(
      identity,
      PREKEY_ALGORITHM_X25519,
      keyId,
      publicKey,
      signature,
    );
  } catch {
    return false;
  }
}


async function verifyHostedKemPreKeySignature(
  identity: CompositeIdentityV1,
  keyId: number,
  publicKey: PublicKey | Uint8Array,
  signature: Signature,
): Promise<boolean> {
  try {
    return await verifyMlKem1024PreKey(identity, keyId, publicKey, signature);
  } catch {
    return false;
  }
}


async function registrationPreKeysMatchIdentity(
  identity: CompositeIdentityV1,
  prekeys: HostedSignalProtocolRelayRegistrationPreKeys,
): Promise<boolean> {
  for (const prekey of prekeys.signedPreKeys) {
    if (prekey.signature === undefined) return false;
    const signature = bytesToBase64(prekey.signature) as Signature;
    const valid =
      prekey.algorithm === 'ec-x25519'
        ? await verifyHostedEcSignedPreKeySignature(
            identity,
            prekey.keyId,
            prekey.publicKey,
            signature,
          )
        : await verifyHostedKemPreKeySignature(
            identity,
            prekey.keyId,
            prekey.publicKey,
            signature,
          );
    if (!valid) return false;
  }
  for (const prekey of prekeys.oneTimePreKeys) {
    if (prekey.algorithm !== 'kem-ml-kem-1024') continue;
    if (prekey.signature === undefined) return false;
    const valid = await verifyHostedKemPreKeySignature(
      identity,
      prekey.keyId,
      prekey.publicKey,
      bytesToBase64(prekey.signature) as Signature,
    );
    if (!valid) return false;
  }
  return true;
}


/** @internal The registration snapshot of an identity, made once and then kept. */
export async function getOrCreateRegistrationSnapshot(
  storage: SignalProtocolLocalStore,
  publishableKey: string,
  identity: CompositeIdentityV1,
  registrationId: number,
  identityKeyPair: StoredIdentityKeyPair,
): Promise<HostedRegistrationSnapshot> {
  const metadataKey = await registrationSnapshotMetadataKey(
    REGISTRATION_SNAPSHOT_METADATA_PREFIX,
    publishableKey,
    identity,
    registrationId,
  );
  const stored = await readHostedStoreRecord(storage, metadataKey);
  if (stored) {
    const decoded = await decodeRegistrationSnapshot(stored, identity, registrationId);
    if (await registrationPreKeysMatchIdentity(identity, decoded.registrationPreKeys)) {
      return decoded;
    }
  }
  return storeRegistrationSnapshot(
    storage,
    metadataKey,
    identity,
    registrationId,
    await getOrCreateRegistrationPreKeys(storage, identityKeyPair),
  );
}


/**
 * Replaces the stored registration snapshot after the Relay refused its
 * operation ID for good. The new snapshot keeps the identity and the signed
 * prekeys and adds a fresh one-time batch, so its operation ID is new.
 */
export async function replaceRefusedRegistrationSnapshot(
  storage: SignalProtocolLocalStore,
  publishableKey: string,
  identity: CompositeIdentityV1,
  identityKeyPair: StoredIdentityKeyPair,
): Promise<void> {
  const { registrationId } = identityKeyPair;
  const key = await registrationSnapshotMetadataKey(REGISTRATION_SNAPSHOT_METADATA_PREFIX, publishableKey, identity, registrationId);
  await storeRegistrationSnapshot(storage, key, identity, registrationId, await createReregistrationPreKeys(storage, identityKeyPair));
}


/**
 * The snapshot of a re-registration. It keeps the signed prekeys and adds a
 * fresh one-time batch of each type, so its operation ID is new. The Relay
 * then cannot answer it with an earlier registration of this identity.
 *
 * The snapshot stays pending until the Relay registers it, so a retry after a
 * lost answer repeats the same operation. `promote` makes it the stored
 * registration snapshot.
 */
export async function getOrCreateReregistrationSnapshot(
  storage: SignalProtocolLocalStore,
  publishableKey: string,
  identity: CompositeIdentityV1,
  registrationId: number,
  identityKeyPair: StoredIdentityKeyPair,
): Promise<HostedRegistrationSnapshot & { promote(): Promise<void> }> {
  const [pendingKey, registeredKey] = await Promise.all(
    [
      REREGISTRATION_SNAPSHOT_METADATA_PREFIX,
      REGISTRATION_SNAPSHOT_METADATA_PREFIX,
    ].map((prefix) =>
      registrationSnapshotMetadataKey(
        prefix,
        publishableKey,
        identity,
        registrationId,
      ),
    ),
  );
  const stored = await readHostedStoreRecord(storage, pendingKey!);
  let snapshot: HostedRegistrationSnapshot | undefined;
  if (stored) {
    const decoded = await decodeRegistrationSnapshot(stored, identity, registrationId);
    if (await registrationPreKeysMatchIdentity(identity, decoded.registrationPreKeys)) {
      snapshot = decoded;
    }
  }
  snapshot ??= await storeRegistrationSnapshot(
    storage,
    pendingKey!,
    identity,
    registrationId,
    await createReregistrationPreKeys(storage, identityKeyPair),
  );
  return {
    ...snapshot,
    async promote() {
      const pending = await readHostedStoreRecord(storage, pendingKey!);
      if (pending) await writeHostedStoreRecord(storage, registeredKey!, pending);
      await deleteHostedStoreRecord(storage, pendingKey!);
    },
  };
}


async function getOrCreateSignedRegistrationPreKeys(
  storage: SignalProtocolLocalStore,
  identity: StoredIdentityKeyPair,
): Promise<HostedSignalProtocolRelayRegistrationPreKeys['signedPreKeys']> {
  const signalIdentity = createCompositeIdentityV1(identity);
  let signedPreKey = await storage.getEcSignedPreKey(undefined, 'aci');
  if (
    !signedPreKey ||
    !(await verifyHostedEcSignedPreKeySignature(
      signalIdentity,
      signedPreKey.keyId,
      signedPreKey.publicKey,
      signedPreKey.signature,
    ))
  ) {
    const nextSignedId = signedPreKey
      ? Math.max(signedPreKey.keyId, await storage.getEcSignedPreKeyMaxId('aci')) + 1
      : undefined;
    signedPreKey = await generateEcSignedPreKey(identity, nextSignedId);
    await storage.storeEcSignedPreKey(signedPreKey, 'aci');
  }
  let kyberPreKey = await storage.getKyberPreKey('aci');
  if (
    !kyberPreKey ||
    !(await verifyHostedKemPreKeySignature(
      signalIdentity,
      kyberPreKey.keyId,
      kyberPreKey.publicKey,
      kyberPreKey.signature,
    ))
  ) {
    const nextKyberId =
      Math.max(kyberPreKey?.keyId ?? 0, await storage.getKyberPreKeyMaxId('aci')) + 1;
    kyberPreKey = await generateKyberLastResortPreKey(identity, nextKyberId);
    await storage.storeKyberPreKey(kyberPreKey, 'aci');
  }
  return [
    {
      algorithm: 'ec-x25519',
      keyId: signedPreKey.keyId,
      publicKey: base64ToBytes(signedPreKey.publicKey),
      signature: base64ToBytes(signedPreKey.signature),
    },
    {
      algorithm: 'kem-ml-kem-1024',
      keyId: kyberPreKey.keyId,
      publicKey: base64ToBytes(kyberPreKey.publicKey),
      signature: base64ToBytes(kyberPreKey.signature),
    },
  ];
}


function registrationOneTimePreKeys(
  ecOneTimePreKeys: Awaited<
    ReturnType<SignalProtocolLocalStore['getEcOneTimePreKeys']>
  >,
  kemOneTimePreKeys: Awaited<
    ReturnType<SignalProtocolLocalStore['getKemOneTimePreKeys']>
  >,
): HostedSignalProtocolRelayRegistrationPreKeys['oneTimePreKeys'] {
  return [
    ...ecOneTimePreKeys.map((prekey) => ({
      algorithm: 'ec-x25519' as const,
      keyId: prekey.keyId,
      publicKey: base64ToBytes(prekey.publicKey),
    })),
    ...kemOneTimePreKeys.map((prekey) => ({
      algorithm: 'kem-ml-kem-1024' as const,
      keyId: prekey.keyId,
      publicKey: base64ToBytes(prekey.publicKey),
      signature: base64ToBytes(prekey.signature),
    })),
  ];
}


async function getOrCreateRegistrationPreKeys(
  storage: SignalProtocolLocalStore,
  identity: StoredIdentityKeyPair,
): Promise<HostedSignalProtocolRelayRegistrationPreKeys> {
  const signedPreKeys = await getOrCreateSignedRegistrationPreKeys(
    storage,
    identity,
  );
  let ecOneTimePreKeys = await storage.getEcOneTimePreKeys('aci');
  if (ecOneTimePreKeys.length === 0) {
    ecOneTimePreKeys = await generateEcOneTimePreKeys(
      HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT,
      0,
    );
    await storage.storeEcOneTimePreKeys(ecOneTimePreKeys, 'aci');
  }
  const signalIdentity = createCompositeIdentityV1(identity);
  const storedKemOneTimePreKeys = await storage.getKemOneTimePreKeys('aci');
  const validKemOneTimePreKeys: typeof storedKemOneTimePreKeys = [];
  for (const prekey of storedKemOneTimePreKeys) {
    if (
      await verifyHostedKemPreKeySignature(
        signalIdentity,
        prekey.keyId,
        prekey.publicKey,
        prekey.signature,
      )
    ) {
      validKemOneTimePreKeys.push(prekey);
    }
  }
  let kemOneTimePreKeys = validKemOneTimePreKeys;
  if (kemOneTimePreKeys.length === 0) {
    kemOneTimePreKeys = await generateKemOneTimePreKeys(
      identity,
      HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT,
      nextOneTimePreKeyId(storedKemOneTimePreKeys),
    );
    await storage.storeKemOneTimePreKeys(kemOneTimePreKeys, 'aci');
  }
  return {
    signedPreKeys,
    oneTimePreKeys: registrationOneTimePreKeys(
      ecOneTimePreKeys,
      kemOneTimePreKeys,
    ),
  };
}


/**
 * The prekeys of a re-registration. Each fresh batch starts above the highest
 * stored ID of its type, so no ID names a key that a peer may still address.
 */
async function createReregistrationPreKeys(
  storage: SignalProtocolLocalStore,
  identity: StoredIdentityKeyPair,
): Promise<HostedSignalProtocolRelayRegistrationPreKeys> {
  const signedPreKeys = await getOrCreateSignedRegistrationPreKeys(
    storage,
    identity,
  );
  const ecOneTimePreKeys = await generateEcOneTimePreKeys(
    HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT,
    nextOneTimePreKeyId(await storage.getEcOneTimePreKeys('aci')),
  );
  await storage.storeEcOneTimePreKeys(ecOneTimePreKeys, 'aci');
  const kemOneTimePreKeys = await generateKemOneTimePreKeys(
    identity,
    HOSTED_REGISTRATION_ONE_TIME_PREKEY_COUNT,
    nextOneTimePreKeyId(await storage.getKemOneTimePreKeys('aci')),
  );
  await storage.storeKemOneTimePreKeys(kemOneTimePreKeys, 'aci');
  return {
    signedPreKeys,
    oneTimePreKeys: registrationOneTimePreKeys(
      ecOneTimePreKeys,
      kemOneTimePreKeys,
    ),
  };
}


export function assertOperationId(value: string): string {
  if (!value || value.length > 128) {
    throw new Error('Signal Protocol Relay operation ID is invalid');
  }
  return value;
}


export function assertIdentityAssertion(assertion: string): string {
  if (!assertion || assertion.length > 64 * 1024) {
    throw new Error('Identity provider returned an invalid assertion');
  }
  return assertion;
}
