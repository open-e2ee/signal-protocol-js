import { readSignalProtocolRelayResponse } from '../../signal-relay-wire/signal-relay-response-reference';
import { HostedSignalProtocolRelayResumeError } from '../hosted-resume-error';

import { bytesToBase64 } from '../../../internal/crypto';
import type { SignalProtocolLocalStore } from '../../../types';
import type { HostedSignalProtocolRelayConnection } from '../hosted-connection';
import type {
  HostedSignalProtocolRelayDeviceAuthentication,
  HostedSignalProtocolRelayRegistrationPreKeys,
  HostedSignalProtocolRelayManagedDeviceLinkRequest,
  HostedSignalProtocolRelayManagedDeviceLinkResult,
} from '../hosted-types';
import { deleteStoredMemberIdentity, writeStoredMemberIdentity } from '../hosted-member-identity';
import { parseMemberIdentityEcho, type MemberIdentityEcho } from '../../../internal/identity/member-text';
import { rethrowDeviceLinkRequired } from '../hosted-device-link-required-error';
import { HostedSignalProtocolRelayDeviceProvisioningError } from '../hosted-device-provisioning-error';
import { storedPublication } from '../hosted-prekey-publication';
import { hostedStoreRecordKey, readHostedStoreRecord, writeHostedStoreRecord } from '../hosted-store-records';
import { postJson, record } from '../../signal-relay-wire/signal-relay-http';
import { registrationMaterialFingerprint, signalProtocolRelayScopeId, signalRegistration } from '../provisioning/hosted-registration-material';
import { SESSION_METADATA_PREFIX, adoptLinkedDeviceSession, hostedSignalProtocolRelayAccountScopeDigest, registrationChallenge, sessionMetadataKey, parseSession, tokenExpiration, requiredNumber, requiredString, responseScopeId, type StoredHostedSignalProtocolRelaySession, type HostedSignalProtocolRelayTransportBootstrapRequest } from './session-auth';

import {
  HostedSignalProtocolRelayHttpTransport,
  type HostedSignalProtocolRelayTransportResult,
} from './http-transport';

export async function bootstrapHostedSignalProtocolRelayTransport(
  request: HostedSignalProtocolRelayTransportBootstrapRequest,
): Promise<HostedSignalProtocolRelayTransportResult> {
  const { member, session } = await postJson(
    request.connection,
    request.assertionPurpose === "recover"
      ? "/identity/recover"
      : "/identity/register",
    async () => ({
      assertion: request.assertion,
      assertionPurpose: request.assertionPurpose,
      deviceAuthenticationPublicKey: bytesToBase64(
        request.deviceAuthentication.publicKey,
      ),
      deviceProof: bytesToBase64(
        await request.deviceAuthentication.signChallenge(
          await registrationChallenge(request),
        ),
      ),
      operationId: request.operationId,
      publishableKey: request.connection.publishableKey,
      signalRegistration: signalRegistration(
        request.signalIdentity,
        request.registrationId,
        request.registrationPreKeys,
      ),
    }),
    undefined,
    { decode: async (value, response) => {
      const registration = readSignalProtocolRelayResponse(response, () => {
        if (!record(value))
          throw new Error("Signal Protocol Relay returned an invalid registration");
        return value;
      });
      const materialFingerprint = await registrationMaterialFingerprint(
        request.signalIdentity,
        request.registrationId,
        request.registrationPreKeys,
      );
      return readSignalProtocolRelayResponse(response, () => {
        const generation = requiredNumber(
          registration,
          request.assertionPurpose === "recover"
            ? "deviceAuthorizationGeneration"
            : "generation",
        );
        const memberEcho =
          registration.member === undefined
            ? undefined
            : parseMemberIdentityEcho(registration.member);
        if (registration.member !== undefined && memberEcho === undefined) {
          throw new Error("Signal Protocol Relay returned an invalid registration");
        }
        const session: StoredHostedSignalProtocolRelaySession = {
          canonicalAccountId: requiredString(registration, "canonicalAccountId"),
          deviceId: requiredNumber(registration, "deviceId"),
          deviceToken: requiredString(registration, "deviceToken"),
          generation,
          mailboxGeneration: requiredNumber(registration, "mailboxGeneration"),
          pendingPreKeyPublication: null,
          preKeyPublication: storedPublication(
            generation,
            materialFingerprint,
            request.operationId,
            0,
            request.registrationPreKeys,
          ),
          relayScopeId: responseScopeId(registration, "Signal Protocol Relay returned an invalid registration"),
        };
        if (
          session.relayScopeId !== signalProtocolRelayScopeId(request.connection) ||
          session.deviceId < 1 ||
          session.generation < 0 ||
          session.mailboxGeneration < 0 ||
          tokenExpiration(session.deviceToken, session) <=
            Math.floor(Date.now() / 1_000)
        ) {
          throw new Error("Signal Protocol Relay returned an invalid registration");
        }
        return { member: memberEcho, session };
      });
    } },
  ).catch((error: unknown) => rethrowDeviceLinkRequired(error, request.assertionPurpose !== "recover"));
  const scopeDigest = await hostedSignalProtocolRelayAccountScopeDigest(
    request.connection,
  );
  await writeHostedStoreRecord(
    request.storage,
    hostedStoreRecordKey(SESSION_METADATA_PREFIX, scopeDigest),
    JSON.stringify(session),
  );
  if (member !== undefined) {
    await writeStoredMemberIdentity(request.storage, scopeDigest, member);
  } else {
    await deleteStoredMemberIdentity(request.storage, scopeDigest);
  }
  const transport = new HostedSignalProtocolRelayHttpTransport(
    request.connection,
    request.storage,
    request.deviceAuthentication,
    session,
    true,
  );
  const scopeId = request.connection.relayScopeId.slice();
  return {
    canonicalAccountId: session.canonicalAccountId,
    deviceId: session.deviceId,
    relay: transport,
    relayScopeId: scopeId,
    remoteObjectStore: transport.objectStore,
    transport,
  };
}


/**
 * Read the retained session of `connection` from the store. It sends no
 * request. A strict read throws a `HostedSignalProtocolRelayResumeError` for
 * an absent, invalid, or unreadable session. Otherwise an absent session is
 * `undefined`.
 */
async function readRetainedSession(
  storage: SignalProtocolLocalStore,
  connection: HostedSignalProtocolRelayConnection,
  strict: boolean,
): Promise<StoredHostedSignalProtocolRelaySession | undefined> {
  let stored: string | null;
  try {
    stored = await readHostedStoreRecord(storage, await sessionMetadataKey(connection));
  } catch (cause) {
    if (strict) {
      throw new HostedSignalProtocolRelayResumeError(
        'RETAINED_STATE_UNREADABLE', 'reading-local-state', { cause }
      );
    }
    throw cause;
  }
  if (!stored) {
    if (strict) {
      throw new HostedSignalProtocolRelayResumeError('RETAINED_SESSION_UNAVAILABLE', 'reading-local-state');
    }
    return undefined;
  }
  try {
    return parseSession(stored, connection);
  } catch (cause) {
    if (strict) {
      throw new HostedSignalProtocolRelayResumeError(
        'RETAINED_SESSION_UNAVAILABLE', 'reading-local-state', { cause }
      );
    }
    throw cause;
  }
}


/**
 * @internal Require the retained session of `connection` in the store. It
 * reads only local state and sends no request. It throws the strict-resume
 * error of `resumeHostedSignalProtocolRelayTransport` for each local failure.
 */
export async function assertRetainedHostedSignalProtocolRelaySession(
  storage: SignalProtocolLocalStore,
  connection: HostedSignalProtocolRelayConnection,
): Promise<void> {
  await readRetainedSession(storage, connection, true);
}


export async function resumeHostedSignalProtocolRelayTransport(options: {
  readonly connection: HostedSignalProtocolRelayConnection;
  readonly deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
  readonly storage: SignalProtocolLocalStore;
  /** @internal Strict resume refuses absence before any authentication. */
  readonly requireExisting?: boolean;
  /** @internal Reports actual entry into authentication, after local validation. */
  readonly onAuthenticating?: () => void;
  /**
   * @internal False keeps the renewed device token out of the store, so a
   * check of the device writes nothing. The default is true.
   */
  readonly persistRefreshedToken?: boolean;
}): Promise<HostedSignalProtocolRelayTransportResult | undefined> {
  const session = await readRetainedSession(
    options.storage, options.connection, options.requireExisting === true,
  );
  if (session === undefined) return undefined;
  const transport = new HostedSignalProtocolRelayHttpTransport(
    options.connection,
    options.storage,
    options.deviceAuthentication,
    session,
    options.persistRefreshedToken ?? true,
  );
  options.onAuthenticating?.();
  await transport.ensureAuthenticated(true);
  const scopeId = options.connection.relayScopeId.slice();
  return {
    canonicalAccountId: session.canonicalAccountId,
    deviceId: session.deviceId,
    relay: transport,
    relayScopeId: scopeId,
    remoteObjectStore: transport.objectStore,
    transport,
  };
}


/**
 * Adopt the session of a device that a device link redeem made. The redeem
 * answer must name `accountId`, the account of the link envelope. The new
 * transport keeps protocol version 3, the version of the redeem.
 */
export async function adoptRedeemedHostedSignalProtocolRelayDevice(options: {
  readonly connection: HostedSignalProtocolRelayConnection;
  readonly storage: SignalProtocolLocalStore;
  readonly deviceAuthentication: HostedSignalProtocolRelayDeviceAuthentication;
  readonly value: unknown;
  readonly operationId: string;
  readonly materialFingerprint: string;
  readonly registrationPreKeys: HostedSignalProtocolRelayRegistrationPreKeys;
  readonly accountId: string;
  readonly member?: MemberIdentityEcho;
}): Promise<HostedSignalProtocolRelayTransportResult & HostedSignalProtocolRelayManagedDeviceLinkResult> {
  return adoptLinkedDeviceSession({
    ...options,
    createTransport: (c, s, a, sess, persist = true) =>
      new HostedSignalProtocolRelayHttpTransport(c, s, a, sess, persist),
  });
}


/**
 * Refuse a device link when the stored session of the active device is not
 * device 1. Only the primary device authorizes a link. With no stored session,
 * this check passes and the link refuses later.
 */
export async function assertHostedSignalProtocolRelayPrimaryDevice(
  connection: HostedSignalProtocolRelayConnection,
  activeStorage: SignalProtocolLocalStore,
): Promise<void> {
  const stored = await readHostedStoreRecord(activeStorage, await sessionMetadataKey(connection));
  if (stored && parseSession(stored, connection).deviceId !== 1) {
    throw new HostedSignalProtocolRelayDeviceProvisioningError("NOT_PRIMARY", "Only the primary device can do this");
  }
}


/** Compose a link using a detached active session without publication writes. */
export async function linkHostedSignalProtocolRelayTransport(options: {
  readonly connection: HostedSignalProtocolRelayConnection;
  readonly activeStorage: SignalProtocolLocalStore;
  readonly storage: SignalProtocolLocalStore;
  readonly request: HostedSignalProtocolRelayManagedDeviceLinkRequest;
}): Promise<HostedSignalProtocolRelayTransportResult & HostedSignalProtocolRelayManagedDeviceLinkResult> {
  const stored = await readHostedStoreRecord(options.activeStorage, await sessionMetadataKey(options.connection));
  if (!stored) throw new Error('Signal Protocol Relay device link requires an active hosted session');
  const active = new HostedSignalProtocolRelayHttpTransport(
    options.connection, options.activeStorage, options.request.activeDeviceAuthentication,
    parseSession(stored, options.connection), false,
  );
  return active.linkDevice(options.request, options.storage);
}
