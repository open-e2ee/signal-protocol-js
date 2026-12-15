/**
 * Platform seam for Web Crypto `SubtleCrypto`.
 *
 * Shipped code outside `internal/crypto/` and `internal/platform/` reads
 * `SubtleCrypto` through this module so the platform capability guard stays
 * clean.
 */

export function webCryptoSubtle(): SubtleCrypto | undefined {
  return globalThis.crypto?.subtle;
}
