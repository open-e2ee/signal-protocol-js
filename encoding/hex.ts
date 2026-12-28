/**
 * Hex Encoding Utilities (Public API)
 *
 * Re-exports hex encoding functions from @noble/hashes for
 * consistent usage across the app.
 *
 * @example
 * ```typescript
 * import { bytesToHex, hexToBytes } from './';
 * ```
  *
 * @deprecated Import from `@open-e2ee/signal-protocol-sdk/encoding`. This subpath is removed in v16.0.0.
 */
export { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
