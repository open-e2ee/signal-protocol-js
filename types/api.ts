/**
 * API interface definitions for Signal Protocol.
 *
 * Re-exports domain-owned contracts from sibling modules under .
 */

export type { IdentityType } from '../keys';
export type { SessionRecord } from './session';
export * from './receive-work';
export * from './client-api';
export * from './protocol-store';
export * from './send-log';
export * from './local-store';

// ════════════════════════════════════════════════════════════════════════════
// Group re-exports (defined in internal/groups/manager.ts)
// ════════════════════════════════════════════════════════════════════════════

export type {
  GroupStateStore,
  GroupServer,
  GroupSnapshot,
  GroupChangeLogEntry,
} from '../internal/groups/manager';
