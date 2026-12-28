export { expireDeviceSessionsInRecord, LocalStoreEngine } from './engine';
export { storeSenderKeyRecordWithDriver } from './atomic-ops';
export type {
  AtomicCheck,
  AtomicOp,
  LocalStoreDriver,
  PreparedAtomicBatch,
  VersionedContactIdentity,
} from './driver';
