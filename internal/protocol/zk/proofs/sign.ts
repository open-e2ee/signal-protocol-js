/**
 * Convenience sign/verify wrappers
 *
 *
 * Signatures are such a common ZKP that we provide special functions.
 * A signature proves knowledge of private_key such that public_key = private_key * G.
 */

import type { RistrettoPoint } from './sho';
import { PointArgs } from './args';

import { Statement } from './statement';

/**
 * Verify a Schnorr signature.
 *
 * @param signature Schnorr signature bytes
 * @param publicKey The signer's public key
 * @param message The signed message
 * @throws PokshoException on verification failure
 */
export function schnorrVerifySignature(
  signature: Uint8Array,
  publicKey: RistrettoPoint,
  message: Uint8Array
): void {
  const st = new Statement();
  st.add('public_key', [['private_key', 'G']]);

  const pointArgs = new PointArgs();
  pointArgs.add('public_key', publicKey);

  st.verifyProof(signature, pointArgs, message);
}
