/**
 * Signal Protocol Version Constants
 *
 * Separates Signal Protocol specification versions from
 * wire format versions (our serialization format for that spec).
 *
 * References:
 * - Signal Protocol: https://signal.org/docs/
 * - NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
 */

// =============================================================================
// Specification Versions
// =============================================================================
// Which Signal Protocol specification versions the SDK implements.
// These are for documentation/clarity - they do not go in wire messages.

/** Signal Protocol PQXDH (post-quantum) key-agreement specification */
export const PQXDH_SPEC = 'v1';

/** Signal Protocol Double Ratchet specification */
export const DOUBLE_RATCHET_SPEC = 'v1';

/** Signal Protocol Sender Keys profile (Group Protocol V2) */
export const SENDER_KEY_SPEC = 'v2';

/** Signal Protocol SESAME multi-device specification */
export const SESAME_SPEC = 'v1';

/** ML-KEM Braid (SPQR/Triple Ratchet) specification */
export const ML_KEM_BRAID_SPEC = 'v1';

// =============================================================================
// Wire Format Versions
// =============================================================================
// Our implementation's serialization format. These ARE embedded in messages
// and used for compatibility checking. Can evolve independently of specs.

/** Wire format for RatchetMessage and PreKeyMessage */
export const MESSAGE_FORMAT = 'v2';

/** Persisted format for composite-identity session records */
export const SESSION_FORMAT = 'v4';

/** Wire format for SenderKeyState */
export const SENDER_KEY_FORMAT = 'v2';

/**
 * Sender Key Message version byte
 *
 * Format: ((message_version & 0xF) << 4) | senderkey_message_version
 * Current: (4 << 4) | 4 = 0x44
 *
 * This byte prefixes signed message data for:
 * - Version detection and future migration
 * - Consistent version detection across message codecs
 *
 */
export const SENDER_KEY_MESSAGE_VERSION = 0x44;
