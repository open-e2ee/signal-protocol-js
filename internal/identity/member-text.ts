import { base64ToBytes, bytesToBase64, bytesToUrlSafeBase64, urlSafeToBase64 } from '../crypto';
import type { Base64 } from '../../types';

/** External identity modes that bind an app member to a Signal Protocol Relay account. */
export type ExternalMemberIdentityMode = 'custom-token' | 'provider-bound';

/** Verified external member identity bound to a hosted Signal Protocol Relay account. */
export interface MemberIdentityEcho {
  readonly mode: ExternalMemberIdentityMode;
  readonly issuer: string;
  readonly subject: string;
}

/** Result of resolving one member subject to a Relay account address. */
export type MemberResolveResult =
  | {
      readonly kind: 'member';
      readonly subject: string;
      readonly state: 'bound';
      readonly accountAddress: string;
    }
  | {
      readonly kind: 'member';
      readonly subject: string;
      readonly state: 'unbound';
    };

/** Domain tag for v1 own-account member identity statements. */
export const SIGNAL_RELAY_MEMBER_STATEMENT_DOMAIN_V1 = 'signal-relay-member-statement-v1';

/** Maximum validity window of a signed member identity statement: 1 hour. */
export const MEMBER_STATEMENT_MAX_LIFETIME_MS = 3_600_000;

/**
 * Maximum encoded UTF-8 byte length of a canonical v1 member identity statement.
 * Accommodates worst-case JSON escaping of a 1,024-unit subject and 512-unit issuer.
 */
export const MAXIMUM_MEMBER_STATEMENT_BYTES = 16_384;

/** Subject UTF-16 code unit limit for strict/custom-token profiles. */
export const STRICT_SUBJECT_MAX_UNITS = 1024;

/** Issuer UTF-16 code unit limit for external identity profiles. */
export const PROFILE_ISSUER_MAX_UNITS = 512;

/** Maximum subjects per client open-lookup request. */
export const OPEN_MEMBER_LOOKUP_MAX_SUBJECTS = 25;

/** Maximum subjects per direct backend resolve request. */
export const BACKEND_MEMBER_RESOLVE_MAX_SUBJECTS = 100;

const CANONICAL_ACCOUNT_ADDRESS_PATTERN = /^[A-Za-z0-9_-]{21}[AQgw]$/;

function isWellFormedUnicode(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return false;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/**
 * True for a non-empty string of well-formed Unicode with at most
 * `maximumUnits` UTF-16 code units and no NUL character.
 */
export function isMemberText(value: unknown, maximumUnits: number): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= maximumUnits &&
    !value.includes('\0') &&
    isWellFormedUnicode(value)
  );
}

/** True for a canonical 22-character unpadded base64url encoding of a 16-byte ACI. */
export function isCanonicalAccountAddress(value: unknown): value is string {
  if (typeof value !== 'string' || !CANONICAL_ACCOUNT_ADDRESS_PATTERN.test(value)) {
    return false;
  }
  try {
    const bytes = base64ToBytes(urlSafeToBase64(value) as Base64);
    return bytes.length === 16 && bytesToUrlSafeBase64(bytes) === value;
  } catch {
    return false;
  }
}

/** True for an external identity mode accepted by member lookup and statements. */
export function isExternalMemberIdentityMode(value: unknown): value is ExternalMemberIdentityMode {
  return value === 'custom-token' || value === 'provider-bound';
}

/** Parses and validates a Relay `member` echo object. Returns undefined if invalid. */
export function parseMemberIdentityEcho(value: unknown): MemberIdentityEcho | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  const keys = Object.keys(value).sort().join(',');
  if (keys !== 'issuer,mode,subject') return undefined;
  const record = value as Record<string, unknown>;
  if (
    !isExternalMemberIdentityMode(record.mode) ||
    !isMemberText(record.issuer, PROFILE_ISSUER_MAX_UNITS) ||
    !isMemberText(record.subject, STRICT_SUBJECT_MAX_UNITS)
  ) {
    return undefined;
  }
  return {
    mode: record.mode,
    issuer: record.issuer,
    subject: record.subject,
  };
}

/** Parses and validates a Relay `results` array against the requested `subjects`. */
export function parseMemberResolveResults(
  value: unknown,
  requestedSubjects: readonly string[],
): readonly MemberResolveResult[] | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  const topKeys = Object.keys(value);
  if (topKeys.length !== 1 || topKeys[0] !== 'results') return undefined;
  const results = (value as { readonly results?: unknown }).results;
  if (!Array.isArray(results) || results.length !== requestedSubjects.length) return undefined;
  const parsed: MemberResolveResult[] = [];
  for (let i = 0; i < results.length; i += 1) {
    const entry: unknown = results[i];
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return undefined;
    const item = entry as Record<string, unknown>;
    const expectedSubject = requestedSubjects[i];
    if (item.kind !== 'member' || item.subject !== expectedSubject) return undefined;
    const itemKeys = Object.keys(item).sort().join(',');
    if (item.state === 'unbound') {
      if (itemKeys !== 'kind,state,subject') return undefined;
      parsed.push({ kind: 'member', state: 'unbound', subject: expectedSubject });
    } else if (item.state === 'bound') {
      if (itemKeys !== 'accountAddress,kind,state,subject') return undefined;
      if (!isCanonicalAccountAddress(item.accountAddress)) return undefined;
      parsed.push({
        kind: 'member',
        state: 'bound',
        subject: expectedSubject,
        accountAddress: item.accountAddress,
      });
    } else {
      return undefined;
    }
  }
  return parsed;
}

/** Validates a canonical standard-base64 byte string up to `maximumBytes`. */
export function decodeCanonicalBase64Within(value: unknown, maximumBytes: number): Uint8Array | undefined {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4 * Math.ceil(maximumBytes / 3)) {
    return undefined;
  }
  try {
    const decoded = base64ToBytes(value as Base64);
    if (decoded.length === 0 || decoded.length > maximumBytes || bytesToBase64(decoded) !== value) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}
