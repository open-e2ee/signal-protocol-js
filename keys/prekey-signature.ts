import {
  base64ToBytes,
  secureZeroBytes,
  sign,
  signWithRawKey,
  stringToBytes,
  verify,
} from '../internal/crypto';
import { deriveIdentityCommitment } from './identity';
import type { CompositeIdentityV1, IdentityKeyPair } from './types';
import type { PublicKey, Signature } from './branded';

export const PREKEY_SIGNATURE_V1_DOMAIN = 'signal-protocol-js prekey signature v1';
const PREKEY_SIGNATURE_V1_DOMAIN_BYTES = stringToBytes(PREKEY_SIGNATURE_V1_DOMAIN);
export const PREKEY_ALGORITHM_X25519 = 0x01;
export const PREKEY_ALGORITHM_ML_KEM_1024 = 0x0a;

function validatePreKeyInputs(algorithmTag: number, keyId: number, serializedPublicKey: Uint8Array): void {
  if (algorithmTag !== PREKEY_ALGORITHM_X25519 && algorithmTag !== PREKEY_ALGORITHM_ML_KEM_1024) {
    throw new Error(`Unsupported prekey algorithm tag: ${String(algorithmTag)}`);
  }
  if (!Number.isSafeInteger(keyId) || keyId < 0 || keyId > 0xffff_ffff) {
    throw new Error('Prekey ID must be an unsigned 32-bit integer');
  }
  if (serializedPublicKey.length === 0) throw new Error('Prekey public key cannot be empty');
  if (
    algorithmTag === PREKEY_ALGORITHM_ML_KEM_1024 &&
    serializedPublicKey[0] !== PREKEY_ALGORITHM_ML_KEM_1024
  ) {
    throw new Error('ML-KEM-1024 prekey signature requires the complete 0x0A-tagged public key');
  }
}

function buildPreKeyContextWithCommitment(
  commitment: Uint8Array,
  algorithmTag: number,
  keyId: number,
  serializedPublicKey: Uint8Array
): Uint8Array {
  validatePreKeyInputs(algorithmTag, keyId, serializedPublicKey);
  const out = new Uint8Array(
    PREKEY_SIGNATURE_V1_DOMAIN_BYTES.length + commitment.length + 5 + serializedPublicKey.length
  );
  let offset = 0;
  out.set(PREKEY_SIGNATURE_V1_DOMAIN_BYTES, offset);
  offset += PREKEY_SIGNATURE_V1_DOMAIN_BYTES.length;
  out.set(commitment, offset);
  offset += commitment.length;
  out[offset++] = algorithmTag;
  out[offset++] = (keyId >>> 24) & 0xff;
  out[offset++] = (keyId >>> 16) & 0xff;
  out[offset++] = (keyId >>> 8) & 0xff;
  out[offset++] = keyId & 0xff;
  out.set(serializedPublicKey, offset);
  return out;
}

export function createPreKeySignatureContext(
  identity: CompositeIdentityV1,
  algorithmTag: number,
  keyId: number,
  serializedPublicKey: Uint8Array
): Uint8Array {
  return buildPreKeyContextWithCommitment(
    deriveIdentityCommitment(identity),
    algorithmTag,
    keyId,
    serializedPublicKey
  );
}

/**
 * Reusable batch prekey signer that hoists identity-commitment derivation and
 * Ed25519 private key decoding across a batch of prekeys. Always call
 * `dispose()` in a `finally` block to zero the decoded private key bytes.
 */
export function createPreKeySigner(identityKeyPair: IdentityKeyPair): {
  sign(algorithmTag: number, keyId: number, serializedPublicKey: Uint8Array): Signature;
  dispose(): void;
} {
  const commitment = deriveIdentityCommitment({
    version: 1,
    x25519PublicKey: identityKeyPair.dhKey.publicKey,
    ed25519PublicKey: identityKeyPair.signingKey.publicKey,
  });
  const privateKeyBytes = base64ToBytes(identityKeyPair.signingKey.privateKey);
  return {
    sign(algorithmTag: number, keyId: number, serializedPublicKey: Uint8Array): Signature {
      const context = buildPreKeyContextWithCommitment(
        commitment,
        algorithmTag,
        keyId,
        serializedPublicKey
      );
      return signWithRawKey(privateKeyBytes, context);
    },
    dispose(): void {
      secureZeroBytes(privateKeyBytes);
    },
  };
}

export async function signPreKey(
  identityKeyPair: IdentityKeyPair,
  algorithmTag: number,
  keyId: number,
  serializedPublicKey: Uint8Array
): Promise<Signature> {
  const identity: CompositeIdentityV1 = {
    version: 1,
    x25519PublicKey: identityKeyPair.dhKey.publicKey,
    ed25519PublicKey: identityKeyPair.signingKey.publicKey,
  };
  return await sign(
    identityKeyPair.signingKey.privateKey,
    createPreKeySignatureContext(identity, algorithmTag, keyId, serializedPublicKey)
  );
}

export async function verifyPreKeySignature(
  identity: CompositeIdentityV1,
  algorithmTag: number,
  keyId: number,
  serializedPublicKey: PublicKey | Uint8Array,
  signature: Signature
): Promise<boolean> {
  const bytes =
    typeof serializedPublicKey === 'string'
      ? base64ToBytes(serializedPublicKey)
      : serializedPublicKey;
  return await verify(
    identity.ed25519PublicKey,
    createPreKeySignatureContext(identity, algorithmTag, keyId, bytes),
    signature
  );
}

/** Sign the canonical tagged ML-KEM-1024 prekey in its full identity context. */
export async function signMlKem1024PreKey(
  identityKeyPair: IdentityKeyPair,
  keyId: number,
  serializedPublicKey: Uint8Array
): Promise<Signature> {
  return signPreKey(
    identityKeyPair,
    PREKEY_ALGORITHM_ML_KEM_1024,
    keyId,
    serializedPublicKey
  );
}

/** Verify the canonical tagged ML-KEM-1024 prekey in its full identity context. */
export async function verifyMlKem1024PreKey(
  identity: CompositeIdentityV1,
  keyId: number,
  serializedPublicKey: PublicKey | Uint8Array,
  signature: Signature
): Promise<boolean> {
  return verifyPreKeySignature(
    identity,
    PREKEY_ALGORITHM_ML_KEM_1024,
    keyId,
    serializedPublicKey,
    signature
  );
}
