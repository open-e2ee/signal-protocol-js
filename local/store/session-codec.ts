/** Lossless JSON codec shared by every persistent SessionRecord adapter. */

export {
  deserializeSessionRecord,
  serializeSessionRecord,
  type SerializeSessionRecordOptions,
  type SessionRecordBinaryEncoding,
} from '../../internal/session/session-codec';
