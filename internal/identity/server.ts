import { ed25519 } from '@noble/curves/ed25519.js';
import { HostedSignalProtocolRelayHttpError } from '../../types/errors-signal-relay-http';
import { MANAGED_SIGNAL_RELAY_PROFILES } from '../../types/signal-relay-trust';
import { signalRelayProtocolHeaders } from '../../types/signal-relay-protocol';
import type { PublicKey, Signature } from '../../keys';
import type { Base64 } from '../../types';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUrlSafeBase64,
  constantTimeEqual,
  generateRandomBytes,
  stringToBytes,
  urlSafeToBase64,
  verify,
} from '../crypto';
import { concatFields, encodeBytesField } from '../encoding/proto/primitives';
import { parseUrl, utf8Decode, webCryptoSubtle } from '../platform';
import { validateServerCertificate } from '../protocol/sealed-sender/certificate';
import {
  decodeServerCertificate,
  decodeServerCertificateData,
} from '../protocol/sealed-sender/proto';
import {
  BACKEND_MEMBER_RESOLVE_MAX_SUBJECTS,
  decodeCanonicalBase64Within,
  isCanonicalAccountAddress,
  isExternalMemberIdentityMode,
  isMemberText,
  MAXIMUM_MEMBER_STATEMENT_BYTES,
  MEMBER_STATEMENT_MAX_LIFETIME_MS,
  parseMemberResolveResults,
  PROFILE_ISSUER_MAX_UNITS,
  SIGNAL_RELAY_MEMBER_STATEMENT_DOMAIN_V1,
  STRICT_SUBJECT_MAX_UNITS,
  type ExternalMemberIdentityMode,
  type MemberIdentityEcho,
  type MemberResolveResult,
} from './member-text';

const MAXIMUM_SIGNER_CERTIFICATE_BYTES = 2048;
const MAX_ASSERTION_LIFETIME_SECONDS = 600;
const DEFAULT_ASSERTION_LIFETIME_SECONDS = 300;
const DEFAULT_RESOLVE_TOKEN_LIFETIME_SECONDS = 120;
const RESERVED_ASSERTION_CLAIMS = new Set([
  'assurance',
  'aud',
  'exp',
  'iat',
  'iss',
  'jti',
  'nbf',
  'purpose',
  'token_use',
]);

export type RelayIdentityProfileName = keyof typeof MANAGED_SIGNAL_RELAY_PROFILES;

/** @deprecated Use {@link RelayIdentityProfileName}. Removed in v16.0.0. */
export type ManagedSignalRelayProfileName = RelayIdentityProfileName;

export type IdentityAssertionPurpose = 'register' | 'recover' | 'refresh';
export type IdentityAssertionAssurance = 'normal' | 'recent' | 'step-up';

/** Input fields of a canonical v1 member identity statement. */
export interface MemberIdentityStatementFields {
  /** The 16-byte Signal Protocol Relay project-environment scope. */
  readonly signalRelayScopeId: Uint8Array;
  readonly accountAddress: string;
  readonly identityMode: ExternalMemberIdentityMode;
  readonly issuer: string;
  readonly subject: string;
  readonly notBeforeMilliseconds: number;
  readonly notAfterMilliseconds: number;
}

/** Signed own-account member identity statement returned by the Relay. */
export interface SignedMemberIdentityStatement {
  readonly statement: string;
  readonly signature: string;
  readonly signerCertificate: string;
  readonly accountAddress?: string;
  readonly member?: MemberIdentityEcho;
  readonly notBeforeMilliseconds?: number;
  readonly notAfterMilliseconds?: number;
}

/** Verified own-account member identity statement returned by {@link verifyMemberStatement}. */
export interface VerifiedMemberIdentityStatement {
  readonly signalRelayScopeId: Uint8Array;
  readonly accountAddress: string;
  readonly member: MemberIdentityEcho;
  readonly notBeforeMilliseconds: number;
  readonly notAfterMilliseconds: number;
}

/** Machine-readable reason code thrown by {@link verifyMemberStatement} on verification failure. */
export type MemberStatementVerificationFailureReason =
  | 'INVALID_POLICY'
  | 'MALFORMED_INPUT'
  | 'MALFORMED_STATEMENT'
  | 'SCOPE_MISMATCH'
  | 'NOT_YET_VALID'
  | 'EXPIRED'
  | 'WRAPPER_MISMATCH'
  | 'EXPECTED_CLAIM_MISMATCH'
  | 'INVALID_CERTIFICATE'
  | 'REVOKED_ISSUER'
  | 'INVALID_SIGNATURE';

/**
 * Error thrown by {@link verifyMemberStatement} when a signed member identity
 * statement fails policy, encoding, freshness, claim, certificate, or signature checks.
 */
export class MemberStatementVerificationError extends Error {
  public readonly reason: MemberStatementVerificationFailureReason;

  public constructor(reason: MemberStatementVerificationFailureReason, detail: string) {
    super(`Member identity statement verification failed (${reason}): ${detail}`);
    this.name = 'MemberStatementVerificationError';
    this.reason = reason;
  }
}

/** Trust policy for offline verification of a Relay-signed member identity statement. */
export type VerifyMemberStatementPolicy = (
  | {
      /** Built-in managed Signal Protocol Relay profile whose pinned trust roots verify the statement. */
      readonly profile: RelayIdentityProfileName;
      readonly relayUrl?: never;
      readonly trustRoots?: never;
      readonly revokedIssuerKeyIds?: never;
    }
  | {
      /**
       * Hosted Signal Protocol Relay connection URL (`OPEN_E2EE_SIGNAL_RELAY_URL`).
       * Matches its HTTPS origin strictly against built-in pinned Signal Protocol Relay trust roots.
       */
      readonly relayUrl: string;
      readonly profile?: never;
      readonly trustRoots?: never;
      readonly revokedIssuerKeyIds?: never;
    }
  | {
      /** Custom pinned 32-byte Ed25519 trust roots (raw bytes or canonical base64). */
      readonly profile?: never;
      readonly relayUrl?: never;
      readonly trustRoots: readonly (Uint8Array | Base64)[];
      readonly revokedIssuerKeyIds?: readonly number[];
    }
) & {
  /** Expected 16-byte project-environment scope (raw bytes, base64, or base64url). */
  readonly signalRelayScopeId: Uint8Array | string;
  readonly expectedIssuer?: string;
  readonly expectedMode?: ExternalMemberIdentityMode;
  readonly expectedSubject?: string;
  readonly expectedAccountAddress?: string;
  /** Verification timestamp in Unix epoch milliseconds. Defaults to `Date.now()`. */
  readonly nowMilliseconds?: number;
  /** Clock-skew tolerance in milliseconds applied to statement bounds (0 to 60,000; defaults to 30,000). */
  readonly clockSkewMilliseconds?: number;
};

/** Structural ES256 private JWK accepted by server identity helpers (DOM-free). */
export interface IdentitySigningJwk {
  readonly kty?: string;
  readonly crv?: string;
  readonly x?: string;
  readonly y?: string;
  readonly d?: string;
  readonly kid?: string;
  readonly alg?: string;
  readonly use?: string;
  readonly key_ops?: readonly string[];
  readonly ext?: boolean;
}

/** Structural WebCrypto key accepted by server identity helpers (compatible with DOM and Node WebCrypto). */
export interface IdentitySigningCryptoKey {
  readonly type: string;
  readonly extractable: boolean;
  readonly algorithm: { readonly name: string };
  readonly usages: readonly string[];
}

/** Minimal fetch signature accepted by {@link resolveMembers} (DOM-free). */
export type IdentityServerFetch = (
  input: string,
  init?: {
    readonly method?: string;
    readonly headers?: Record<string, string>;
    readonly body?: string;
    readonly redirect?: 'manual';
  },
) => Promise<{
  readonly ok: boolean;
  readonly status: number;
  json(): Promise<unknown>;
}>;

/** Options for signing a short-lived ES256 custom-token identity assertion. */
export interface IssueIdentityAssertionOptions {
  /** Private P-256 ECDSA key as a WebCrypto `CryptoKey` or JWK. */
  readonly privateKey: IdentitySigningCryptoKey | IdentitySigningJwk;
  /** Key ID configured in the project's custom-token identity profile. */
  readonly kid: string;
  /** Exact issuer configured in the project's identity profile. */
  readonly issuer: string;
  /** Exact audience configured in the project's identity profile. */
  readonly audience: string;
  /** Application member identifier (exact text, no NUL, <= 1024 UTF-16 code units). */
  readonly subject: string;
  /** JWT claim name carrying `subject` matching the profile's `subjectClaim`. Defaults to `'sub'`. */
  readonly subjectClaim?: string;
  readonly purpose: IdentityAssertionPurpose;
  /**
   * Authentication assurance level. Required for `purpose: 'recover'`;
   * defaults to `'normal'` for `'register'` and `'refresh'`.
   */
  readonly assurance?: IdentityAssertionAssurance;
  /** Unique assertion ID (`jti`). Defaults to 16 random base64url bytes. */
  readonly jti?: string;
  /** Lifetime in seconds (1..600). Defaults to 300. */
  readonly expiresInSeconds?: number;
  /** Current Unix timestamp in seconds. Defaults to `Math.floor(Date.now() / 1000)`. */
  readonly nowSeconds?: number;
}

/** Options for direct backend member resolution (`POST /signal/v1/backend/members/resolve`). */
export type ResolveMembersOptions = (
  | {
      /** Built-in managed Signal Protocol Relay profile. */
      readonly profile: RelayIdentityProfileName;
      /** Project environment publishable key (`pk_sandbox_...` or `pk_prod_...`). */
      readonly publishableKey: string;
      readonly origin?: never;
      readonly relayUrl?: never;
    }
  | {
      /** Explicit Signal Protocol Relay origin URL (for example `https://signal-relay.example.com`). */
      readonly profile?: never;
      readonly origin: string;
      /** Project environment publishable key (`pk_sandbox_...` or `pk_prod_...`). */
      readonly publishableKey: string;
      readonly relayUrl?: never;
    }
  | {
      /**
       * Full Signal Protocol Relay connection URL (`OPEN_E2EE_SIGNAL_RELAY_URL`,
       * e.g. `https://signal-relay.example.com/signal/v1/connection/pk_prod_...`).
       * Extracts `origin` and `publishableKey` automatically.
       */
      readonly profile?: never;
      readonly origin?: never;
      readonly relayUrl: string;
      /** Optional publishable key cross-check; must match the key encoded in `relayUrl` when supplied. */
      readonly publishableKey?: string;
    }
) & {
  /** Private P-256 ECDSA key configured in the project's strict identity profile. */
  readonly privateKey: IdentitySigningCryptoKey | IdentitySigningJwk;
  readonly kid: string;
  readonly issuer: string;
  readonly audience: string;
  /** 1 to 100 application member subjects to resolve. */
  readonly subjects: readonly string[];
  /** Custom `fetch` implementation. Defaults to `globalThis.fetch`. */
  readonly fetch?: IdentityServerFetch;
  /** Current Unix timestamp in seconds. Defaults to `Math.floor(Date.now() / 1000)`. */
  readonly nowSeconds?: number;
};

function getSubtleCrypto(): SubtleCrypto {
  const subtle = webCryptoSubtle();
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is required for Signal Protocol Relay server identity operations');
  }
  return subtle;
}

async function importEs256PrivateKey(
  key: IdentitySigningCryptoKey | IdentitySigningJwk,
): Promise<CryptoKey> {
  if (typeof CryptoKey !== 'undefined' && key instanceof CryptoKey) {
    return key;
  }
  if ('type' in key && key.type === 'private' && 'usages' in key && Array.isArray(key.usages)) {
    return key as unknown as CryptoKey;
  }
  return getSubtleCrypto().importKey(
    'jwk',
    key as unknown as JsonWebKey,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
}

async function signEs256Jwt(
  privateKey: IdentitySigningCryptoKey | IdentitySigningJwk,
  kid: string,
  claims: Record<string, unknown>,
): Promise<string> {
  if (typeof kid !== 'string' || kid.length === 0 || kid.length > 256) {
    throw new Error('Identity signing key ID (kid) must be a non-empty string');
  }
  const cryptoKey = await importEs256PrivateKey(privateKey);
  const encodedHeader = bytesToUrlSafeBase64(
    stringToBytes(JSON.stringify({ alg: 'ES256', kid, typ: 'JWT' })),
  );
  const encodedClaims = bytesToUrlSafeBase64(stringToBytes(JSON.stringify(claims)));
  const signingInput = stringToBytes(`${encodedHeader}.${encodedClaims}`);
  const signature = new Uint8Array(
    await getSubtleCrypto().sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      cryptoKey,
      signingInput as Uint8Array<ArrayBuffer>,
    ),
  );
  return `${encodedHeader}.${encodedClaims}.${bytesToUrlSafeBase64(signature)}`;
}

function parseScopeBytes(scope: Uint8Array | string): Uint8Array {
  if (scope instanceof Uint8Array) {
    if (scope.length !== 16) {
      throw new MemberStatementVerificationError(
        'INVALID_POLICY',
        'Signal Protocol Relay scope ID must be 16 bytes',
      );
    }
    return scope;
  }
  if (typeof scope !== 'string' || scope.length === 0) {
    throw new MemberStatementVerificationError(
      'INVALID_POLICY',
      'Signal Protocol Relay scope ID is invalid',
    );
  }
  let decoded: Uint8Array | undefined;
  if (/^[A-Za-z0-9_-]{21}[AQgw]$/.test(scope)) {
    try {
      const candidate = base64ToBytes(urlSafeToBase64(scope) as Base64);
      if (candidate.length === 16 && bytesToUrlSafeBase64(candidate) === scope) {
        decoded = candidate;
      }
    } catch {
      decoded = undefined;
    }
  } else {
    decoded = decodeCanonicalBase64Within(scope, 16);
    if (decoded && decoded.length !== 16) decoded = undefined;
  }
  if (!decoded) {
    throw new MemberStatementVerificationError(
      'INVALID_POLICY',
      'Signal Protocol Relay scope ID must be a 16-byte scope',
    );
  }
  return decoded;
}

function isValidEd25519PublicKey(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  try {
    const point = ed25519.Point.fromBytes(bytes);
    return !point.isSmallOrder();
  } catch {
    return false;
  }
}

function parseHttpsOrigin(origin: string): string {
  let parsed: ReturnType<typeof parseUrl>;
  try {
    parsed = parseUrl(origin);
  } catch {
    throw new Error('Signal Protocol Relay origin must be a valid HTTPS origin');
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.search !== '' ||
    (parsed.pathname !== '' && parsed.pathname !== '/')
  ) {
    throw new Error('Signal Protocol Relay origin must be a valid HTTPS origin');
  }
  return parsed.origin;
}

const CONNECTION_LOCATOR_PATH = /^\/signal\/v1\/connection\/([A-Za-z0-9_-]{1,255})$/u;

function parseSignalProtocolRelayConnectionUrl(relayUrl: string): {
  readonly origin: string;
  readonly publishableKey: string;
} {
  let parsed: ReturnType<typeof parseUrl>;
  try {
    parsed = parseUrl(relayUrl);
  } catch {
    throw new Error('Signal Protocol Relay relayUrl must be a valid HTTPS connection URL');
  }
  const match = CONNECTION_LOCATOR_PATH.exec(parsed.pathname);
  if (
    parsed.protocol !== 'https:' ||
    parsed.search !== '' ||
    parsed.href !== relayUrl ||
    !match ||
    !match[1]
  ) {
    throw new Error(
      'Signal Protocol Relay relayUrl must be an HTTPS /signal/v1/connection/<publishableKey> URL',
    );
  }
  return { origin: parsed.origin, publishableKey: match[1] };
}

function parseTrustRoots(policy: VerifyMemberStatementPolicy): {
  readonly trustRoots: readonly Uint8Array[];
  readonly revokedIssuerKeyIds: readonly number[];
} {
  if (policy.relayUrl !== undefined) {
    let parsed: ReturnType<typeof parseUrl>;
    try {
      parsed = parseUrl(policy.relayUrl);
    } catch {
      throw new MemberStatementVerificationError(
        'INVALID_POLICY',
        'relayUrl must be a valid HTTPS Signal Protocol Relay URL',
      );
    }
    if (parsed.protocol !== 'https:') {
      throw new MemberStatementVerificationError(
        'INVALID_POLICY',
        'relayUrl must use HTTPS',
      );
    }
    const matched = Object.values(MANAGED_SIGNAL_RELAY_PROFILES).find(
      (candidate) => candidate.origin === parsed.origin,
    );
    if (!matched) {
      throw new MemberStatementVerificationError(
        'INVALID_POLICY',
        `relayUrl origin ${parsed.origin} does not match a built-in Signal Protocol Relay profile; pass explicit trustRoots instead`,
      );
    }
    return {
      trustRoots: matched.trustRoots.map((root) => base64ToBytes(root)),
      revokedIssuerKeyIds: matched.revokedIssuerKeyIds,
    };
  }
  if (policy.profile !== undefined) {
    const managed = MANAGED_SIGNAL_RELAY_PROFILES[policy.profile];
    if (!managed) {
      throw new MemberStatementVerificationError(
        'INVALID_POLICY',
        `Unknown Signal Protocol Relay profile: ${String(policy.profile)}`,
      );
    }
    return {
      trustRoots: managed.trustRoots.map((root) => base64ToBytes(root)),
      revokedIssuerKeyIds: managed.revokedIssuerKeyIds,
    };
  }
  if (!Array.isArray(policy.trustRoots) || policy.trustRoots.length === 0) {
    throw new MemberStatementVerificationError(
      'INVALID_POLICY',
      'Member statement verification requires at least one pinned trust root',
    );
  }
  const trustRoots = policy.trustRoots.map((root) => {
    const bytes = root instanceof Uint8Array ? root : decodeCanonicalBase64Within(root, 32);
    if (!bytes || !isValidEd25519PublicKey(bytes)) {
      throw new MemberStatementVerificationError(
        'INVALID_POLICY',
        'Member statement trust root must be a valid non-small-order Ed25519 public key',
      );
    }
    return bytes;
  });
  const revokedIssuerKeyIds = policy.revokedIssuerKeyIds ?? [];
  for (const id of revokedIssuerKeyIds) {
    if (!Number.isSafeInteger(id) || id < 0 || id > 0xffff_ffff) {
      throw new MemberStatementVerificationError(
        'INVALID_POLICY',
        'Member statement revoked issuer key ID is invalid',
      );
    }
  }
  return { trustRoots, revokedIssuerKeyIds };
}

/** Encodes canonical v1 member identity statement bytes matching Relay's signer. */
export function encodeMemberIdentityStatement(fields: MemberIdentityStatementFields): Uint8Array {
  if (
    !(fields.signalRelayScopeId instanceof Uint8Array) ||
    fields.signalRelayScopeId.length !== 16 ||
    !isCanonicalAccountAddress(fields.accountAddress) ||
    !isExternalMemberIdentityMode(fields.identityMode) ||
    !isMemberText(fields.issuer, PROFILE_ISSUER_MAX_UNITS) ||
    !isMemberText(fields.subject, STRICT_SUBJECT_MAX_UNITS) ||
    !Number.isSafeInteger(fields.notBeforeMilliseconds) ||
    !Number.isSafeInteger(fields.notAfterMilliseconds) ||
    fields.notBeforeMilliseconds <= 0 ||
    fields.notAfterMilliseconds <= fields.notBeforeMilliseconds ||
    fields.notAfterMilliseconds - fields.notBeforeMilliseconds > MEMBER_STATEMENT_MAX_LIFETIME_MS
  ) {
    throw new Error('Member identity statement fields are invalid');
  }
  return stringToBytes(
    JSON.stringify([
      SIGNAL_RELAY_MEMBER_STATEMENT_DOMAIN_V1,
      bytesToBase64(fields.signalRelayScopeId),
      fields.accountAddress,
      fields.identityMode,
      fields.issuer,
      fields.subject,
      fields.notBeforeMilliseconds,
      fields.notAfterMilliseconds,
    ]),
  );
}

/**
 * Signs a short-lived ES256 identity assertion (`token_use: "identity"`) for a
 * custom-token Signal Protocol Relay project environment.
 *
 * @example
 * ```ts
 * const assertion = await issueIdentityAssertion({
 *   privateKey: identitySigningPrivateKey,
 *   kid: 'auth-key-2026',
 *   issuer: 'https://auth.example.com',
 *   audience: 'chat-prod',
 *   subject: session.userId,
 *   purpose: request.purpose,
 *   assurance: request.assurance,
 * });
 * ```
 */
export async function issueIdentityAssertion(
  options: IssueIdentityAssertionOptions,
): Promise<string> {
  if (!isMemberText(options.issuer, PROFILE_ISSUER_MAX_UNITS)) {
    throw new Error('Identity assertion issuer is invalid');
  }
  if (typeof options.audience !== 'string' || options.audience.length === 0 || options.audience.length > 512) {
    throw new Error('Identity assertion audience is invalid');
  }
  if (!isMemberText(options.subject, STRICT_SUBJECT_MAX_UNITS)) {
    throw new Error('Identity assertion subject is invalid');
  }
  if (
    options.purpose !== 'register' &&
    options.purpose !== 'recover' &&
    options.purpose !== 'refresh'
  ) {
    throw new Error('Identity assertion purpose is invalid');
  }
  const subjectClaim = options.subjectClaim ?? 'sub';
  if (
    typeof subjectClaim !== 'string' ||
    subjectClaim.length === 0 ||
    subjectClaim.length > 128 ||
    RESERVED_ASSERTION_CLAIMS.has(subjectClaim)
  ) {
    throw new Error('Identity assertion subjectClaim is invalid');
  }
  if (options.purpose === 'recover' && options.assurance === undefined) {
    throw new Error('Identity assertion assurance is required for recovery');
  }
  const assurance = options.assurance ?? 'normal';
  if (assurance !== 'normal' && assurance !== 'recent' && assurance !== 'step-up') {
    throw new Error('Identity assertion assurance is invalid');
  }
  const expiresInSeconds = options.expiresInSeconds ?? DEFAULT_ASSERTION_LIFETIME_SECONDS;
  if (
    !Number.isSafeInteger(expiresInSeconds) ||
    expiresInSeconds < 1 ||
    expiresInSeconds > MAX_ASSERTION_LIFETIME_SECONDS
  ) {
    throw new Error('Identity assertion lifetime must be between 1 and 600 seconds');
  }
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1_000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
    throw new Error('Identity assertion timestamp is invalid');
  }
  const jti = options.jti ?? bytesToUrlSafeBase64(await generateRandomBytes(16));
  if (typeof jti !== 'string' || jti.length === 0 || jti.length > 512) {
    throw new Error('Identity assertion jti is invalid');
  }
  return signEs256Jwt(options.privateKey, options.kid, {
    assurance,
    aud: options.audience,
    exp: nowSeconds + expiresInSeconds,
    iat: nowSeconds,
    iss: options.issuer,
    jti,
    nbf: nowSeconds,
    purpose: options.purpose,
    [subjectClaim]: options.subject,
    token_use: 'identity',
  });
}

/**
 * Directly resolves 1 to 100 application member subjects to Signal Protocol Relay
 * account addresses from a customer backend (`POST /signal/v1/backend/members/resolve`).
 * Signs a short-lived ES256 JWS with `token_use: "member-resolve"` using an active
 * key from the project's strict/custom-token identity profile.
 *
 * @example
 * ```ts
 * const results = await resolveMembers({
 *   relayUrl: process.env.OPEN_E2EE_SIGNAL_RELAY_URL!,
 *   privateKey: identitySigningPrivateKey,
 *   kid: 'auth-key-2026',
 *   issuer: 'https://auth.example.com',
 *   audience: 'chat-prod',
 *   subjects: ['user_alice', 'user_bob'],
 * });
 * ```
 */
export async function resolveMembers(
  options: ResolveMembersOptions,
): Promise<readonly MemberResolveResult[]> {
  let rawOrigin: string | undefined;
  let publishableKey: string;
  if (options.relayUrl !== undefined) {
    const parsedConnection = parseSignalProtocolRelayConnectionUrl(options.relayUrl);
    if (
      options.publishableKey !== undefined &&
      options.publishableKey !== parsedConnection.publishableKey
    ) {
      throw new Error(
        'Signal Protocol Relay publishableKey does not match the key in relayUrl',
      );
    }
    rawOrigin = parsedConnection.origin;
    publishableKey = parsedConnection.publishableKey;
  } else {
    if (typeof options.publishableKey !== 'string' || options.publishableKey.length === 0) {
      throw new Error('Signal Protocol Relay publishableKey is required');
    }
    publishableKey = options.publishableKey;
    rawOrigin =
      options.profile !== undefined
        ? MANAGED_SIGNAL_RELAY_PROFILES[options.profile]?.origin
        : options.origin;
  }
  if (!isMemberText(options.issuer, PROFILE_ISSUER_MAX_UNITS)) {
    throw new Error('Backend member resolve issuer is invalid');
  }
  if (typeof options.audience !== 'string' || options.audience.length === 0 || options.audience.length > 512) {
    throw new Error('Backend member resolve audience is invalid');
  }
  if (
    !Array.isArray(options.subjects) ||
    options.subjects.length < 1 ||
    options.subjects.length > BACKEND_MEMBER_RESOLVE_MAX_SUBJECTS
  ) {
    throw new Error(
      `resolveMembers requires between 1 and ${BACKEND_MEMBER_RESOLVE_MAX_SUBJECTS} subjects`,
    );
  }
  for (const subject of options.subjects) {
    if (!isMemberText(subject, STRICT_SUBJECT_MAX_UNITS)) {
      throw new Error('Backend member resolve subject is invalid');
    }
  }
  if (!rawOrigin) {
    throw new Error('A valid Signal Protocol Relay profile, origin, or relayUrl is required');
  }
  const origin = parseHttpsOrigin(rawOrigin);
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1_000);
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
    throw new Error('Backend member resolve timestamp is invalid');
  }
  const token = await signEs256Jwt(options.privateKey, options.kid, {
    aud: options.audience,
    exp: nowSeconds + DEFAULT_RESOLVE_TOKEN_LIFETIME_SECONDS,
    iat: nowSeconds,
    iss: options.issuer,
    jti: bytesToUrlSafeBase64(await generateRandomBytes(16)),
    nbf: nowSeconds,
    publishable_key: publishableKey,
    token_use: 'member-resolve',
  });
  const fetchFn: IdentityServerFetch | undefined =
    options.fetch ?? (globalThis.fetch as unknown as IdentityServerFetch | undefined);
  if (typeof fetchFn !== 'function') {
    throw new Error('A fetch implementation is required for resolveMembers');
  }
  const endpoint = `${origin}/signal/v1/backend/members/resolve`;
  const response = await fetchFn(endpoint, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      ...signalRelayProtocolHeaders(),
    },
    body: JSON.stringify({
      publishableKey,
      subjects: options.subjects,
    }),
    redirect: 'manual',
  });
  if (response.status >= 300 && response.status < 400) {
    throw new HostedSignalProtocolRelayHttpError(
      response.status,
      'REDIRECT_REFUSED',
      'Signal Protocol Relay backend member resolve refused a redirect',
      { retryable: false },
    );
  }
  if (!response.ok) {
    let code = 'UNKNOWN';
    let retryable = false;
    let data: Readonly<Record<string, unknown>> | undefined;
    let detail = `HTTP ${response.status}`;
    try {
      const errorBody: unknown = await response.json();
      if (
        typeof errorBody === 'object' &&
        errorBody !== null &&
        'error' in errorBody &&
        typeof (errorBody as { error?: { code?: unknown } }).error?.code === 'string'
      ) {
        const err = (
          errorBody as {
            error: {
              code: string;
              message?: unknown;
              retryable?: unknown;
              details?: unknown;
            };
          }
        ).error;
        code = err.code;
        retryable = err.retryable === true;
        if (
          typeof err.details === 'object' &&
          err.details !== null &&
          !Array.isArray(err.details)
        ) {
          data = err.details as Readonly<Record<string, unknown>>;
        }
        detail =
          typeof err.message === 'string' && err.message.length > 0
            ? `${err.code}: ${err.message}`
            : err.code;
      }
    } catch {
      // keep HTTP status detail
    }
    throw new HostedSignalProtocolRelayHttpError(
      response.status,
      code,
      `Signal Protocol Relay backend member resolve failed (${detail})`,
      { retryable, ...(data !== undefined ? { data } : {}) },
    );
  }
  const payload: unknown = await response.json();
  const parsed = parseMemberResolveResults(payload, options.subjects);
  if (!parsed) {
    throw new Error('Signal Protocol Relay returned an invalid member resolve response');
  }
  return parsed;
}

function failStatementVerification(
  reason: MemberStatementVerificationFailureReason,
  detail: string,
): never {
  throw new MemberStatementVerificationError(reason, detail);
}

/**
 * Verifies a Relay-signed own-account member identity statement offline against
 * the caller's pinned trust roots (never a downloaded root).
 *
 * @example
 * ```ts
 * const verified = await verifyMemberStatement(statement, {
 *   relayUrl: process.env.OPEN_E2EE_SIGNAL_RELAY_URL!,
 *   signalRelayScopeId,
 *   expectedSubject: session.userId,
 * });
 * ```
 */
export async function verifyMemberStatement(
  value: SignedMemberIdentityStatement,
  policy: VerifyMemberStatementPolicy,
): Promise<VerifiedMemberIdentityStatement> {
  const expectedScopeId = parseScopeBytes(policy.signalRelayScopeId);
  const { trustRoots, revokedIssuerKeyIds } = parseTrustRoots(policy);
  const nowMilliseconds = policy.nowMilliseconds ?? Date.now();
  const clockSkewMilliseconds = policy.clockSkewMilliseconds ?? 30_000;
  if (
    !Number.isSafeInteger(nowMilliseconds) ||
    nowMilliseconds <= 0 ||
    !Number.isSafeInteger(clockSkewMilliseconds) ||
    clockSkewMilliseconds < 0 ||
    clockSkewMilliseconds > 60_000
  ) {
    failStatementVerification(
      'INVALID_POLICY',
      'nowMilliseconds must be positive and clockSkewMilliseconds must be between 0 and 60,000',
    );
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    failStatementVerification('MALFORMED_INPUT', 'statement payload must be an object');
  }
  const record = value as unknown as Record<string, unknown>;
  const allowedKeys = new Set([
    'accountAddress',
    'member',
    'notAfterMilliseconds',
    'notBeforeMilliseconds',
    'signature',
    'signerCertificate',
    'statement',
  ]);
  for (const key of Object.keys(record)) {
    if (!allowedKeys.has(key)) {
      failStatementVerification('MALFORMED_INPUT', `unexpected field "${key}"`);
    }
  }
  const statementBytes = decodeCanonicalBase64Within(
    record.statement,
    MAXIMUM_MEMBER_STATEMENT_BYTES,
  );
  const signatureBytes = decodeCanonicalBase64Within(record.signature, 64);
  const signerCertBytes = decodeCanonicalBase64Within(
    record.signerCertificate,
    MAXIMUM_SIGNER_CERTIFICATE_BYTES,
  );
  if (!statementBytes || !signatureBytes || signatureBytes.length !== 64 || !signerCertBytes) {
    failStatementVerification(
      'MALFORMED_INPUT',
      'statement, 64-byte signature, and signerCertificate must be canonical base64',
    );
  }
  let decodedTuple: unknown;
  try {
    decodedTuple = JSON.parse(utf8Decode(statementBytes, { fatal: true }));
  } catch {
    failStatementVerification('MALFORMED_STATEMENT', 'statement is not valid UTF-8 JSON');
  }
  if (
    !Array.isArray(decodedTuple) ||
    decodedTuple.length !== 8 ||
    decodedTuple[0] !== SIGNAL_RELAY_MEMBER_STATEMENT_DOMAIN_V1 ||
    typeof decodedTuple[1] !== 'string' ||
    !isCanonicalAccountAddress(decodedTuple[2]) ||
    !isExternalMemberIdentityMode(decodedTuple[3]) ||
    !isMemberText(decodedTuple[4], PROFILE_ISSUER_MAX_UNITS) ||
    !isMemberText(decodedTuple[5], STRICT_SUBJECT_MAX_UNITS) ||
    typeof decodedTuple[6] !== 'number' ||
    typeof decodedTuple[7] !== 'number'
  ) {
    failStatementVerification('MALFORMED_STATEMENT', 'statement tuple fields are invalid');
  }
  const signalRelayScopeId = decodeCanonicalBase64Within(decodedTuple[1], 16);
  if (!signalRelayScopeId || signalRelayScopeId.length !== 16) {
    failStatementVerification('MALFORMED_STATEMENT', 'statement scope ID must be 16 bytes');
  }
  const fields: MemberIdentityStatementFields = {
    signalRelayScopeId,
    accountAddress: decodedTuple[2],
    identityMode: decodedTuple[3],
    issuer: decodedTuple[4],
    subject: decodedTuple[5],
    notBeforeMilliseconds: decodedTuple[6],
    notAfterMilliseconds: decodedTuple[7],
  };
  let canonicalBytes: Uint8Array;
  try {
    canonicalBytes = encodeMemberIdentityStatement(fields);
  } catch {
    failStatementVerification('MALFORMED_STATEMENT', 'statement fields failed canonical validation');
  }
  if (!constantTimeEqual(statementBytes, canonicalBytes)) {
    failStatementVerification('MALFORMED_STATEMENT', 'statement bytes are not canonical');
  }
  if (!constantTimeEqual(fields.signalRelayScopeId, expectedScopeId)) {
    failStatementVerification(
      'SCOPE_MISMATCH',
      'statement signalRelayScopeId does not match expected environment scope',
    );
  }
  if (nowMilliseconds + clockSkewMilliseconds < fields.notBeforeMilliseconds) {
    failStatementVerification(
      'NOT_YET_VALID',
      'statement notBeforeMilliseconds is in the future beyond allowed clock skew',
    );
  }
  if (nowMilliseconds - clockSkewMilliseconds > fields.notAfterMilliseconds) {
    failStatementVerification(
      'EXPIRED',
      'statement notAfterMilliseconds has expired beyond allowed clock skew',
    );
  }
  // If the caller passed the full HTTP response wrapper, require every echoed field to match the signed tuple.
  if (record.accountAddress !== undefined && record.accountAddress !== fields.accountAddress) {
    failStatementVerification('WRAPPER_MISMATCH', 'outer accountAddress does not match signed statement');
  }
  if (
    record.notBeforeMilliseconds !== undefined &&
    record.notBeforeMilliseconds !== fields.notBeforeMilliseconds
  ) {
    failStatementVerification('WRAPPER_MISMATCH', 'outer notBeforeMilliseconds does not match signed statement');
  }
  if (
    record.notAfterMilliseconds !== undefined &&
    record.notAfterMilliseconds !== fields.notAfterMilliseconds
  ) {
    failStatementVerification('WRAPPER_MISMATCH', 'outer notAfterMilliseconds does not match signed statement');
  }
  if (record.member !== undefined) {
    const outerMember = record.member as Record<string, unknown>;
    if (
      typeof outerMember !== 'object' ||
      outerMember === null ||
      Array.isArray(outerMember) ||
      Object.keys(outerMember).sort().join(',') !== 'issuer,mode,subject' ||
      outerMember.mode !== fields.identityMode ||
      outerMember.issuer !== fields.issuer ||
      outerMember.subject !== fields.subject
    ) {
      failStatementVerification('WRAPPER_MISMATCH', 'outer member object does not match signed statement');
    }
  }
  if (policy.expectedIssuer !== undefined && fields.issuer !== policy.expectedIssuer) {
    failStatementVerification('EXPECTED_CLAIM_MISMATCH', 'statement issuer does not match expectedIssuer');
  }
  if (policy.expectedMode !== undefined && fields.identityMode !== policy.expectedMode) {
    failStatementVerification('EXPECTED_CLAIM_MISMATCH', 'statement mode does not match expectedMode');
  }
  if (policy.expectedSubject !== undefined && fields.subject !== policy.expectedSubject) {
    failStatementVerification('EXPECTED_CLAIM_MISMATCH', 'statement subject does not match expectedSubject');
  }
  if (
    policy.expectedAccountAddress !== undefined &&
    fields.accountAddress !== policy.expectedAccountAddress
  ) {
    failStatementVerification(
      'EXPECTED_CLAIM_MISMATCH',
      'statement accountAddress does not match expectedAccountAddress',
    );
  }
  try {
    const outer = decodeServerCertificate(signerCertBytes);
    const canonicalOuter = concatFields(
      encodeBytesField(1, outer.certificate),
      encodeBytesField(2, outer.signature),
    );
    if (!constantTimeEqual(signerCertBytes, canonicalOuter)) {
      failStatementVerification('INVALID_CERTIFICATE', 'signer certificate encoding is not canonical');
    }
    const issuer = decodeServerCertificateData(outer.certificate);
    if (revokedIssuerKeyIds.includes(issuer.id)) {
      failStatementVerification('REVOKED_ISSUER', `signer certificate issuer key ID ${issuer.id} is revoked`);
    }
    if (
      !isValidEd25519PublicKey(issuer.key) ||
      fields.notBeforeMilliseconds < issuer.notBefore ||
      fields.notAfterMilliseconds > issuer.notAfter ||
      outer.signature.length !== 64
    ) {
      failStatementVerification(
        'INVALID_CERTIFICATE',
        'signer certificate key, validity window, or signature length is invalid',
      );
    }
    const certCheckTime =
      nowMilliseconds + clockSkewMilliseconds >= issuer.notBefore &&
      nowMilliseconds - clockSkewMilliseconds <= issuer.notAfter
        ? Math.min(Math.max(nowMilliseconds, issuer.notBefore), issuer.notAfter)
        : nowMilliseconds;
    await validateServerCertificate(
      {
        id: issuer.id,
        publicKey: bytesToBase64(issuer.key),
        notBefore: issuer.notBefore,
        notAfter: issuer.notAfter,
        certificateBytes: bytesToBase64(outer.certificate),
        signature: bytesToBase64(outer.signature),
      },
      trustRoots.map(bytesToBase64),
      certCheckTime,
    );
    const validSignature = await verify(
      bytesToBase64(issuer.key) as PublicKey,
      statementBytes,
      bytesToBase64(signatureBytes) as Signature,
    );
    if (!validSignature) {
      failStatementVerification('INVALID_SIGNATURE', 'Ed25519 statement signature is invalid');
    }
  } catch (error) {
    if (error instanceof MemberStatementVerificationError) throw error;
    failStatementVerification(
      'INVALID_CERTIFICATE',
      'signer certificate chain failed validation against pinned trust roots',
    );
  }
  return {
    signalRelayScopeId: new Uint8Array(fields.signalRelayScopeId),
    accountAddress: fields.accountAddress,
    member: {
      mode: fields.identityMode,
      issuer: fields.issuer,
      subject: fields.subject,
    },
    notBeforeMilliseconds: fields.notBeforeMilliseconds,
    notAfterMilliseconds: fields.notAfterMilliseconds,
  };
}

/**
 * Verifies a Relay-signed member identity statement and invokes `bind` with the
 * verified `(member, accountAddress)` mapping.
 *
 * @example
 * ```ts
 * await verifyAndBind(
 *   statement,
 *   { relayUrl: process.env.OPEN_E2EE_SIGNAL_RELAY_URL!, signalRelayScopeId, expectedSubject: session.userId },
 *   async ({ member, accountAddress }) => {
 *     await db.saveSignalBinding(member.subject, accountAddress);
 *   },
 * );
 * ```
 */
export async function verifyAndBind<T>(
  statement: SignedMemberIdentityStatement,
  policy: VerifyMemberStatementPolicy,
  bind: (verified: VerifiedMemberIdentityStatement) => T | Promise<T>,
): Promise<T> {
  const verified = await verifyMemberStatement(statement, policy);
  return bind(verified);
}
