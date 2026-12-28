import { hostedAssertionIdentifier } from '../hosted-assertion-id';
import { HostedSignalProtocolRelayHttpError } from '../hosted-http-error';
import { utf8Decode } from '../../../internal/platform';
import type {
  DeliveryClass,
  Envelope,
  SignalProtocolRelayServer,
  PreKeyInventory,
} from '../../../remote/signal-relay/types';
import type { CompositeIdentityV1, IdentityType } from '../../../keys/types';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUrlSafeBase64,
  concatBytes,
  sha256,
  stringToBytes,
} from '../../../internal/crypto';
import type { Base64, SignalProtocolLocalStore } from '../../../types';
import type { HostedSignalProtocolRelayConnection } from '../hosted-connection';
import type {
  HostedSignalProtocolRelayDeviceAuthentication,
  HostedSignalProtocolRelayManagedDeviceLinkResult,
  HostedSignalProtocolRelayRegistrationPreKeys,
} from '../hosted-types';
import type { SignalProtocolRemoteObjectStore } from '../../../remote/object-store';
import {
  writeStoredMemberIdentity,
  type HostedSignalProtocolRelayMemberStatement,
} from '../hosted-member-identity';
import {
  decodeCanonicalBase64Within,
  isCanonicalAccountAddress,
  MAXIMUM_MEMBER_STATEMENT_BYTES,
  parseMemberIdentityEcho,
  type MemberIdentityEcho,
} from '../../../internal/identity/member-text';
import { SIGNAL_RELAY_PROOF_LABELS } from '../../signal-relay-wire/signal-relay-protocol';
import { HostedAnonymousDelivery } from '../hosted-anonymous-delivery';
import type { BoundedFanOut } from '../../../internal/concurrency/bounded-fan-out';
import {
  parseStoredPendingPublication,
  parseStoredPublication,
  storedPublication,
  type HostedPreKeyStatus,
  type StoredHostedPendingPreKeyPublication,
  type StoredHostedPreKeyPublication,
} from '../hosted-prekey-publication';
import { markSignalProtocolRelayDeviceRefusal } from '../../signal-relay-wire/signal-relay-device-refusal';
import {
  hostedStoreRecordKey,
  readHostedStoreRecord,
  writeHostedStoreRecord,
  type HostedStoreRecordKey,
  type HostedStoreRecordPrefix,
} from '../hosted-store-records';
import { record, type JsonRecord } from '../../signal-relay-wire/signal-relay-http';
import {
  decodeBase64Url,
  registrationMaterialFingerprint,
  signalProtocolRelayScopeId,
  text,
} from '../provisioning/hosted-registration-material';

export const SESSION_METADATA_PREFIX: HostedStoreRecordPrefix = {
  current: "signalRelay.session.v2:",
  earlier: "hostedRelay.session.v1:",
};

export const DEVICE_TOKEN_REFRESH_SECONDS = 60;

export const PREKEY_EXPIRY_MILLISECONDS = 30 * 24 * 60 * 60 * 1000;

export const DELIVERY_WIRE_VERSION = 1;


export interface StoredHostedSignalProtocolRelaySession {
  canonicalAccountId: string;
  deviceId: number;
  deviceToken: string;
  generation: number;
  mailboxGeneration: number;
  pendingPreKeyPublication: StoredHostedPendingPreKeyPublication | null;
  preKeyPublication: StoredHostedPreKeyPublication;
  relayScopeId: string;
}


export interface HostedDeviceDirectoryEntry {
  deviceId: number;
  generation: number;
  mailboxGeneration: number;
  /** Present only in the caller's own account listing. */
  lastSeenAt?: number | null;
  /** The encrypted name of a device that a redeem made, in the own listing only. */
  encryptedName?: Uint8Array;
  /** The link time in milliseconds of a device that a redeem made, in the own listing only. */
  linkedAt?: number;
}


/** The rotation inventory that one status read describes. */
export function inventoryFromStatus(status: HostedPreKeyStatus): PreKeyInventory {
  const metadata = (algorithm: string) => {
    const key = status.signedPreKeys.find(
      (candidate) => candidate.algorithm === algorithm,
    );
    return key
      ? {
          keyId: key.keyId,
          createdAt: key.acceptedAtMilliseconds,
          expiresAt: key.acceptedAtMilliseconds + PREKEY_EXPIRY_MILLISECONDS,
          publicKey: bytesToBase64(key.publicKey),
        }
      : null;
  };
  return {
    ecSignedPreKey: metadata("ec-x25519"),
    kemLastResortPreKey: metadata("kem-ml-kem-1024"),
    ecOneTimePreKeyCount: status.oneTimePreKeyCounts["ec-x25519"] ?? 0,
    kemOneTimePreKeyCount: status.oneTimePreKeyCounts["kem-ml-kem-1024"] ?? 0,
  };
}


export interface HostedDeliveryWireEnvelope {
  ciphertext: string;
  contentHint?: number;
  messageType: Envelope["messageType"];
  timestamp: number;
  version: typeof DELIVERY_WIRE_VERSION;
}


export interface HostedSignalProtocolRelayTransportBootstrapRequest {
  readonly assertion: string;
  readonly assertionPurpose: "register" | "recover";
  readonly connection: HostedSignalProtocolRelayConnection;
  readonly deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
  readonly operationId: string;
  readonly registrationId: number;
  readonly registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
  readonly signalIdentity: CompositeIdentityV1;
  readonly storage: SignalProtocolLocalStore;
}


/**
 * @internal A deletion intent whose submitted phase the store holds. Only such
 * an intent makes a deletion request, so a lost request stays readable by status.
 */
export interface HostedSignalProtocolRelayAccountDeletionSubmission {
  readonly phase: "submitted";
  readonly operationId: string;
  readonly deletionStatusToken: string;
}


export interface HostedTransportInstance extends SignalProtocolRelayServer {
  readonly objectStore: SignalProtocolRemoteObjectStore;
  ensureAuthenticated(force?: boolean): Promise<void>;
}

export interface HostedSignalProtocolRelayTransportResultBase<
  TTransport extends HostedTransportInstance = HostedTransportInstance,
> {
  readonly canonicalAccountId: string;
  readonly deviceId: number;
  readonly relay: SignalProtocolRelayServer;
  readonly relayScopeId: Uint8Array;
  readonly remoteObjectStore: SignalProtocolRemoteObjectStore;
  readonly transport: TTransport;
}


/**
 * The Relay refusal codes that end a subscription when the Relay marks them
 * not retryable: a deleted account or device, a missing resource, and an
 * expired operation. The same request gets the same refusal again.
 */
export const CONCLUSIVE_REFUSAL_CODES: ReadonlySet<string> = new Set([
  "AUTHORITY_DENIED",
  "NOT_FOUND",
  "OPERATION_EXPIRED",
]);


/**
 * Returns true for a Relay refusal that a retry gets again. A refusal that the
 * Relay marks `retryable`, for example a missing binding during a Relay
 * outage, is not conclusive.
 */
export function isConclusiveRefusal(error: unknown): boolean {
  return (
    error instanceof HostedSignalProtocolRelayHttpError &&
    !error.retryable &&
    CONCLUSIVE_REFUSAL_CODES.has(error.code)
  );
}


/**
 * Returns true for the refusal that a bearer route gives the unexpired device
 * token of a removed device. A missing device row, and a missing destination,
 * get the same refusal. Only the device token refresh answers
 * `DEVICE_REVOKED`, so only a refresh tells the standing of this device.
 */
export function isStandingRefusal(
  error: unknown,
): error is HostedSignalProtocolRelayHttpError {
  return (
    error instanceof HostedSignalProtocolRelayHttpError &&
    !error.retryable &&
    error.code === "NOT_FOUND"
  );
}


/**
 * A durable delivery whose mailbox reset inside its acknowledgment hold
 * answers 503 `DELIVERY_UNCERTAIN`. The operation identifier makes a repeat
 * exact, so the transport sends the same request once more before it
 * surfaces the error. An ephemeral delivery is best-effort, so an uncertain
 * answer on that class is not repeated. When `beforeRepeat` rejects, no repeat
 * starts and the first `DELIVERY_UNCERTAIN` error is thrown.
 */
export async function withOneUncertainRetry<T>(
  deliveryClass: DeliveryClass,
  post: () => Promise<T>,
  beforeRepeat?: () => Promise<void>,
): Promise<T> {
  try {
    return await post();
  } catch (error) {
    if (
      deliveryClass === "ephemeral" ||
      !(error instanceof HostedSignalProtocolRelayHttpError) ||
      error.code !== "DELIVERY_UNCERTAIN"
    ) {
      throw error;
    }
    try {
      await beforeRepeat?.();
    } catch {
      throw error;
    }
    return post();
  }
}


/** The Relay takes at most this many ids in each HTTP acknowledgment list. */
export const MAXIMUM_ACKNOWLEDGMENT_IDS = 100;


export function strings(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.every((entry) => typeof entry === "string")
  );
}


/**
 * The device directory does not list the destination, so no mailbox
 * generation names it. The Relay refuses such a device as NOT_FOUND.
 */
export function missingDestination(userId: string, deviceId: number): Error {
  return markSignalProtocolRelayDeviceRefusal(
    new Error("Signal Protocol Relay destination device does not exist"),
    { code: "NOT_FOUND", userId, deviceId },
  );
}


/** The scope ID of a device response, in the field `signalRelayScopeId`. */
export function responseScopeId(value: JsonRecord, invalid: string): string {
  const scopeId = value.signalRelayScopeId;
  if (typeof scopeId !== "string") throw new Error(invalid);
  return scopeId;
}


export async function registrationChallenge(
  request: HostedSignalProtocolRelayTransportBootstrapRequest,
): Promise<Uint8Array> {
  const labels = SIGNAL_RELAY_PROOF_LABELS;
  return sha256(
    concatBytes(
      request.assertionPurpose === "recover"
        ? labels.recoveryChallenge
        : labels.registrationChallenge,
      text(signalProtocolRelayScopeId(request.connection)),
      text(
        await hostedAssertionIdentifier(
          request.assertion,
          request.assertionPurpose,
          request.operationId,
        ),
      ),
      text(request.operationId),
      text(
        await registrationMaterialFingerprint(
          request.signalIdentity,
          request.registrationId,
          request.registrationPreKeys,
        ),
      ),
    ),
  );
}


/**
 * @internal The digest of the hosted account scope of `connection`: its
 * publishable key and Relay scope. It keys the hosted session and each other
 * record of the same hosted account. The Relay origin is not part of it.
 */
export async function hostedSignalProtocolRelayAccountScopeDigest(
  connection: HostedSignalProtocolRelayConnection,
): Promise<string> {
  return bytesToUrlSafeBase64(
    await sha256(
      concatBytes(
        stringToBytes(connection.publishableKey),
        new Uint8Array([0]),
        connection.relayScopeId,
      ),
    ),
  );
}


export async function sessionMetadataKey(
  connection: HostedSignalProtocolRelayConnection,
): Promise<HostedStoreRecordKey> {
  return hostedStoreRecordKey(
    SESSION_METADATA_PREFIX,
    await hostedSignalProtocolRelayAccountScopeDigest(connection),
  );
}


export function parseSession(
  value: string,
  connection: HostedSignalProtocolRelayConnection,
): StoredHostedSignalProtocolRelaySession {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error("Stored Signal Protocol Relay session is invalid");
  }
  if (
    !record(parsed) ||
    Object.keys(parsed).sort().join(",") !==
      "canonicalAccountId,deviceId,deviceToken,generation,mailboxGeneration,pendingPreKeyPublication,preKeyPublication,relayScopeId" ||
    typeof parsed.canonicalAccountId !== "string" ||
    !parsed.canonicalAccountId ||
    !Number.isSafeInteger(parsed.deviceId) ||
    (parsed.deviceId as number) < 1 ||
    typeof parsed.deviceToken !== "string" ||
    !parsed.deviceToken ||
    !Number.isSafeInteger(parsed.generation) ||
    (parsed.generation as number) < 0 ||
    !Number.isSafeInteger(parsed.mailboxGeneration) ||
    (parsed.mailboxGeneration as number) < 0 ||
    parsed.relayScopeId !== signalProtocolRelayScopeId(connection)
  ) {
    throw new Error("Stored Signal Protocol Relay session is invalid");
  }
  return {
    canonicalAccountId: parsed.canonicalAccountId,
    deviceId: parsed.deviceId as number,
    deviceToken: parsed.deviceToken,
    generation: parsed.generation as number,
    mailboxGeneration: parsed.mailboxGeneration as number,
    pendingPreKeyPublication: parseStoredPendingPublication(
      parsed.pendingPreKeyPublication,
    ),
    preKeyPublication: parseStoredPublication(parsed.preKeyPublication),
    relayScopeId: parsed.relayScopeId,
  };
}


/**
 * The scope claim of a device token. Protocol version 3 names the claim
 * `signal_relay_scope_id`, and protocol version 2 names it
 * `relay_scope_id`. A token that carries both claims with different values
 * has no scope.
 */
export function deviceTokenScopeId(claims: JsonRecord): unknown {
  const scope = claims.signal_relay_scope_id;
  const earlierScope = claims.relay_scope_id;
  if (scope === undefined) return earlierScope;
  return earlierScope === undefined || earlierScope === scope ? scope : undefined;
}


export function tokenExpiration(
  token: string,
  session: StoredHostedSignalProtocolRelaySession,
): number {
  const parts = token.split(".");
  if (parts.length !== 3) return 0;
  try {
    const claims: unknown = JSON.parse(
      utf8Decode(decodeBase64Url(parts[1]!, "Device token")),
    );
    if (
      !record(claims) ||
      claims.account_id !== session.canonicalAccountId ||
      claims.device_id !== session.deviceId ||
      claims.generation !== session.generation ||
      claims.mailbox_generation !== session.mailboxGeneration ||
      deviceTokenScopeId(claims) !== session.relayScopeId ||
      !Number.isSafeInteger(claims.exp)
    ) {
      return 0;
    }
    return claims.exp as number;
  } catch {
    return 0;
  }
}


/**
 * The issuer and audience pairs of a device token. Protocol version 3 issues
 * the second pair. The SDK offers only version 3, but it still accepts the
 * first pair, so a stored device token that a version 2 Relay issued still
 * verifies.
 */
export const SIGNAL_RELAY_DEVICE_TOKEN_ISSUERS = [
  { issuer: 'open-e2ee-relay', audience: 'open-e2ee-relay-device' },
  { issuer: 'signal-relay', audience: 'signal-relay-device' },
] as const;


export function isSignalProtocolRelayDeviceTokenIssuer(issuer: unknown, audience: unknown): boolean {
  return SIGNAL_RELAY_DEVICE_TOKEN_ISSUERS.some(
    (pair) => pair.issuer === issuer && pair.audience === audience,
  );
}


export function decodeJwtJsonSegment(segment: string | undefined, label: string): JsonRecord | undefined {
  if (!segment) return undefined;
  try {
    const parsed: unknown = JSON.parse(utf8Decode(decodeBase64Url(segment, label)));
    return record(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}


export function hasValidDeviceTokenStructure(
  token: string,
  session: StoredHostedSignalProtocolRelaySession,
): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const header = decodeJwtJsonSegment(parts[0], "Device token header");
  const claims = decodeJwtJsonSegment(parts[1], "Device token claims");
  if (
    !header ||
    Object.keys(header).sort().join(",") !== "alg,kid,typ" ||
    header.alg !== "EdDSA" ||
    header.typ !== "JWT" ||
    typeof header.kid !== "string" ||
    !header.kid ||
    !claims ||
    typeof claims.jti !== "string" ||
    !claims.jti ||
    claims.jti.includes("\0") ||
    !isSignalProtocolRelayDeviceTokenIssuer(claims.iss, claims.aud) ||
    claims.token_use !== "device" ||
    typeof claims.account_state_id !== "string" ||
    !claims.account_state_id ||
    !Number.isSafeInteger(claims.iat) ||
    (claims.iat as number) < 0 ||
    tokenExpiration(token, session) <= (claims.iat as number)
  ) {
    return false;
  }
  try {
    return decodeBase64Url(parts[2]!, "Device token signature").length === 64;
  } catch {
    return false;
  }
}


export function assertLinkToken(session: StoredHostedSignalProtocolRelaySession): void {
  if (!hasValidDeviceTokenStructure(session.deviceToken, session))
    throw new Error('Signal Protocol Relay returned an invalid link token');
}


export function requiredNumber(object: JsonRecord, key: string): number {
  const value = object[key];
  if (!Number.isSafeInteger(value))
    throw new Error("Signal Protocol Relay returned invalid data");
  return value as number;
}


export function requiredString(object: JsonRecord, key: string): string {
  const value = object[key];
  if (typeof value !== "string" || !value)
    throw new Error("Signal Protocol Relay returned invalid data");
  return value;
}


export function unsupported(operation: string): never {
  throw new Error(
    `Signal Protocol Relay does not support ${operation} through this contract`,
  );
}


/**
 * @internal The delivery wire that the Relay stores for one envelope. Its
 * length is the size that the Relay compares with its inline payload limit.
 */
export function encodeDeliveryWire(
  envelope: Pick<Envelope, "ciphertext" | "messageType" | "timestamp" | "contentHint">,
): Uint8Array {
  const ciphertext =
    envelope.ciphertext instanceof Uint8Array
      ? bytesToBase64(envelope.ciphertext)
      : envelope.ciphertext;
  if (bytesToBase64(base64ToBytes(ciphertext as Base64)) !== ciphertext) {
    throw new Error("Signal Protocol Relay envelope ciphertext is invalid");
  }
  const wire: HostedDeliveryWireEnvelope = {
    ciphertext,
    ...(envelope.contentHint === undefined
      ? {}
      : { contentHint: envelope.contentHint }),
    messageType: envelope.messageType,
    timestamp: envelope.timestamp,
    version: DELIVERY_WIRE_VERSION,
  };
  return stringToBytes(JSON.stringify(wire));
}


export function decodeDeliveryWire(value: Uint8Array): HostedDeliveryWireEnvelope {
  let wire: unknown;
  try {
    wire = JSON.parse(utf8Decode(value));
  } catch {
    throw new Error("Signal Protocol Relay mailbox envelope is invalid");
  }
  if (
    !record(wire) ||
    typeof wire.ciphertext !== "string" ||
    bytesToBase64(base64ToBytes(wire.ciphertext as Base64)) !==
      wire.ciphertext ||
    (wire.contentHint !== undefined &&
      !Number.isSafeInteger(wire.contentHint)) ||
    typeof wire.messageType !== "string" ||
    !Number.isSafeInteger(wire.timestamp) ||
    wire.version !== DELIVERY_WIRE_VERSION
  ) {
    throw new Error("Signal Protocol Relay mailbox envelope is invalid");
  }
  // Only the fields that the sender encodes leave the wire. The Relay
  // message, not the wire, gives the envelope ID.
  return {
    ciphertext: wire.ciphertext,
    ...(wire.contentHint === undefined
      ? {}
      : { contentHint: wire.contentHint as number }),
    messageType: wire.messageType as Envelope["messageType"],
    timestamp: wire.timestamp as number,
    version: DELIVERY_WIRE_VERSION,
  };
}


export function parseHostedMemberStatement(
  value: unknown,
): HostedSignalProtocolRelayMemberStatement | undefined {
  if (!record(value)) return undefined;
  const keys = Object.keys(value).sort().join(",");
  if (
    keys !==
    "accountAddress,member,notAfterMilliseconds,notBeforeMilliseconds,signature,signerCertificate,statement"
  ) {
    return undefined;
  }
  const member = parseMemberIdentityEcho(value.member);
  const notBeforeMilliseconds = value.notBeforeMilliseconds;
  const notAfterMilliseconds = value.notAfterMilliseconds;
  const statementBytes = decodeCanonicalBase64Within(
    value.statement,
    MAXIMUM_MEMBER_STATEMENT_BYTES,
  );
  const signatureBytes = decodeCanonicalBase64Within(value.signature, 64);
  const signerCertBytes = decodeCanonicalBase64Within(
    value.signerCertificate,
    2048,
  );
  if (
    !isCanonicalAccountAddress(value.accountAddress) ||
    member === undefined ||
    typeof notBeforeMilliseconds !== "number" ||
    !Number.isSafeInteger(notBeforeMilliseconds) ||
    notBeforeMilliseconds <= 0 ||
    typeof notAfterMilliseconds !== "number" ||
    !Number.isSafeInteger(notAfterMilliseconds) ||
    notAfterMilliseconds <= notBeforeMilliseconds ||
    statementBytes === undefined ||
    signatureBytes === undefined ||
    signatureBytes.length !== 64 ||
    signerCertBytes === undefined
  ) {
    return undefined;
  }
  return {
    accountAddress: value.accountAddress,
    member,
    notBeforeMilliseconds,
    notAfterMilliseconds,
    statement: value.statement as string,
    signature: value.signature as string,
    signerCertificate: value.signerCertificate as string,
  };
}


export interface HostedTransportHost {
  readonly connection: HostedSignalProtocolRelayConnection;
  readonly storage: SignalProtocolLocalStore;
  readonly deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
  readonly session: StoredHostedSignalProtocolRelaySession;
  readonly fanOut: BoundedFanOut;
  readonly anonymousDelivery: HostedAnonymousDelivery;
  readonly destinationGenerations: Map<string, number>;
  readonly destinationLookups: Map<string, Promise<unknown>>;
  memberStatementPersistGeneration: number;
  memberIdentityPersistChain: Promise<void>;
  token(force?: boolean): Promise<string>;
  authenticatedPost(
    path: string,
    body: JsonRecord,
    beforeRepeat?: () => Promise<void>,
  ): Promise<unknown>;
  assertCurrentIdentity(userId: string, deviceId: number, identityType?: IdentityType): void;
  updateSession(
    mutate: (current: StoredHostedSignalProtocolRelaySession) => StoredHostedSignalProtocolRelaySession,
    persist?: boolean,
  ): Promise<void>;
  lookUpDestinations(accountAddress: string): Promise<unknown>;
  fetchedContactIdentity(userId: string, identity: CompositeIdentityV1): void;
  createTransport(
    connection: HostedSignalProtocolRelayConnection,
    storage: SignalProtocolLocalStore,
    deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication,
    session: StoredHostedSignalProtocolRelaySession,
    persistRefreshedToken?: boolean,
  ): HostedTransportInstance;
}

/**
 * Adopt the session of a device that a link or a redeem made. The answer
 * must name `accountId` and the relay scope of `connection`, and a device
 * other than `activeDeviceId`. A stored session of the same attempt wins, so
 * a repeat keeps its token state. The session is written before the first
 * token renewal, so a failed renewal leaves a session that a repeat adopts.
 */
export async function adoptLinkedDeviceSession<TTransport extends HostedTransportInstance>(options: {
  readonly connection: HostedSignalProtocolRelayConnection;
  readonly storage: SignalProtocolLocalStore;
  readonly deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
  readonly value: unknown;
  readonly operationId: string;
  readonly materialFingerprint: string;
  readonly registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
  readonly accountId: string;
  readonly activeDeviceId?: number;
  readonly member?: MemberIdentityEcho;
  readonly createTransport: (
    connection: HostedSignalProtocolRelayConnection,
    storage: SignalProtocolLocalStore,
    deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication,
    session: StoredHostedSignalProtocolRelaySession,
    persistRefreshedToken?: boolean,
  ) => TTransport;
}): Promise<HostedSignalProtocolRelayTransportResultBase<TTransport> & HostedSignalProtocolRelayManagedDeviceLinkResult> {
  const { connection, value, storage, operationId, materialFingerprint } = options;
  if (!record(value) || value.accountPreserved !== true || value.protocolStateCopied !== false)
    throw new Error('Signal Protocol Relay returned an invalid managed device link');
  const generation = requiredNumber(value, 'deviceAuthorizationGeneration');
  let session: StoredHostedSignalProtocolRelaySession = {
    canonicalAccountId: requiredString(value, 'canonicalAccountId'),
    deviceId: requiredNumber(value, 'deviceId'),
    deviceToken: requiredString(value, 'deviceToken'),
    generation,
    mailboxGeneration: requiredNumber(value, 'mailboxGeneration'),
    pendingPreKeyPublication: null,
    preKeyPublication: storedPublication(generation, materialFingerprint, operationId, 0, options.registrationPreKeys),
    relayScopeId: responseScopeId(value, 'Signal Protocol Relay returned an invalid managed device link'),
  };
  if (session.canonicalAccountId !== options.accountId ||
      session.relayScopeId !== signalProtocolRelayScopeId(connection) || session.deviceId < 1 ||
      session.deviceId === options.activeDeviceId || generation < 0 || session.mailboxGeneration < 0 ||
      tokenExpiration(session.deviceToken, session) <= 0)
    throw new Error('Signal Protocol Relay returned an invalid managed device link');
  assertLinkToken(session);
  const scopeDigest = await hostedSignalProtocolRelayAccountScopeDigest(connection);
  const key = hostedStoreRecordKey(SESSION_METADATA_PREFIX, scopeDigest);
  const stored = await readHostedStoreRecord(storage, key);
  if (stored !== null) {
    const existing = parseSession(stored, connection);
    assertLinkToken(existing);
    if (existing.canonicalAccountId !== session.canonicalAccountId || existing.deviceId !== session.deviceId ||
        existing.generation !== generation || existing.mailboxGeneration !== session.mailboxGeneration ||
        tokenExpiration(existing.deviceToken, existing) <= 0 ||
        existing.preKeyPublication.authorityGeneration !== generation ||
        (existing.preKeyPublication.revision === 0 &&
          (existing.preKeyPublication.operationId !== operationId ||
           existing.preKeyPublication.materialFingerprint !== materialFingerprint)))
      throw new Error('Stored Signal Protocol Relay link session conflicts with the retained attempt');
    session = existing;
  }
  const transport = options.createTransport(
    connection, storage, options.deviceAuthentication, session, true,
  );
  // Persist the complete shape before synchronization or token renewal can fail.
  try {
    await writeHostedStoreRecord(storage, key, JSON.stringify(session));
    if (options.member !== undefined) {
      await writeStoredMemberIdentity(storage, scopeDigest, options.member);
    }
    await transport.ensureAuthenticated();
  } catch (error) {
    // A renewal refusal cannot prove that the accepted link had no effect.
    if (error instanceof HostedSignalProtocolRelayHttpError && !error.retryable &&
        (error.code === 'KEY_PROOF_INVALID' || error.code === 'CONFLICT'))
      throw new Error('Signal Protocol Relay accepted the link but session adoption failed', { cause: error });
    throw error;
  }
  const scopeId = connection.relayScopeId.slice();
  return {
    canonicalAccountId: session.canonicalAccountId, deviceId: session.deviceId,
    relayScopeId: scopeId,
    relay: transport,
    remoteObjectStore: transport.objectStore, transport,
    accountPreserved: true, protocolStateCopied: false,
  };
}
