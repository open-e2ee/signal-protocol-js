/**
 * In-Memory Storage Package
 *
 * In-memory storage for local development - DO NOT use in production!
 */
import { InMemorySignalProtocolStore, type InMemorySignalProtocolStoreOptions } from './adapter';

export {
  InMemorySignalProtocolStore,
  InMemorySignalProtocolStore as MemoryStore,
  type InMemorySignalProtocolStoreOptions,
  type InMemorySignalProtocolStoreOptions as MemoryStoreOptions,
} from './adapter';
export {
  InjectedStorageWriteError,
  StoreFailureController,
  type StoreFailureOptions,
} from './failures';

export function inMemoryStore(options?: InMemorySignalProtocolStoreOptions): InMemorySignalProtocolStore {
  return new InMemorySignalProtocolStore(options);
}
