import { HostedSignalProtocolRelayHttpError } from '../hosted-http-error';
import { submitHostedSignalProtocolRelayDeviceLink } from '../provisioning/hosted-device-link-transport';
import type {
  ContentKind,
  DeliveryClass,
  DeviceInfo,
  DeviceRegistration,
  GroupMemberDevice,
  SealedSenderAuth,
} from '../../../remote/signal-relay/types';
import {
  bytesToBase64,
  bytesToUrlSafeBase64,
  concatBytes,
  generateRandomBytes,
  sha256,
  stringToBytes,
} from '../../../internal/crypto';
import type { SignalProtocolLocalStore } from '../../../types';
import type { HostedSignalProtocolRelayManagedDeviceLinkRequest, HostedSignalProtocolRelayManagedDeviceLinkResult } from '../hosted-types';
import { readStoredMemberIdentity, writeStoredMemberIdentity, type HostedSignalProtocolRelayMemberStatement } from '../hosted-member-identity';
import { parseMemberResolveResults, type MemberIdentityEcho, type MemberResolveResult } from '../../../internal/identity/member-text';
import { verifyMemberStatement } from '../../../internal/identity/server';
import { rethrowSignalProtocolRelayWorkStopped } from '../../signal-relay-wire/signal-relay-work';
import { deviceSetRefusal, type DeviceSetRefusal } from '../../../remote/signal-relay/device-set';
import { postJson, record, type JsonRecord } from '../../signal-relay-wire/signal-relay-http';
import {
  decodeCanonicalBase64,
  registrationMaterialFingerprint,
  signalRegistration,
  text,
  uint32be,
} from '../provisioning/hosted-registration-material';
import {
  adoptLinkedDeviceSession,
  decodeJwtJsonSegment,
  hostedSignalProtocolRelayAccountScopeDigest,
  requiredNumber,
  unsupported,
  parseHostedMemberStatement,
  type HostedDeviceDirectoryEntry,
  type HostedSignalProtocolRelayTransportResultBase,
  type HostedTransportHost,
  type HostedTransportInstance,
} from './session-auth';


/**
 * One directory lookup for each account at a time. A destination whose
 * account a lookup already reads waits for that lookup.
 */
export function lookUpDestinations(host: HostedTransportHost, accountAddress: string): Promise<unknown> {
  let lookup = host.destinationLookups.get(accountAddress);
  if (lookup === undefined) {
    lookup = host.fanOut
      .request(() => directory(host, accountAddress))
      .finally(() => host.destinationLookups.delete(accountAddress));
    host.destinationLookups.set(accountAddress, lookup);
  }
  return lookup;
}


/**
 * The Relay refused a post to this mailbox generation as NOT_FOUND. True
 * when a new read of the device directory lists the device at another
 * mailbox generation: a recovery replaced the device, so the refusal is
 * the stale-device refusal of the posted generation. False when the read
 * fails, or the directory does not list the device, or lists it at the
 * posted generation. The read refills the destination cache, so a repost
 * goes to the listed generation. An identified post runs in a slot of the
 * relay request bound, so it reads without a slot. A sealed post holds no
 * slot, so it reads under the bound.
 */
export async function destinationRecovered(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  postedGeneration: number,
  underBound: boolean,
): Promise<boolean> {
  try {
    await (underBound
      ? host.fanOut.request(() => directory(host, userId))
      : directory(host, userId));
  } catch (error) {
    rethrowSignalProtocolRelayWorkStopped(error);
    return false;
  }
  const listed = host.destinationGenerations.get(
    `${userId}\0${String(deviceId)}`,
  );
  return listed !== undefined && listed !== postedGeneration;
}


export async function directory(host: HostedTransportHost, 
  userId: string,
): Promise<readonly HostedDeviceDirectoryEntry[]> {
  const value = await host.authenticatedPost("/identity/devices", {
    accountAddress: userId,
    publishableKey: host.connection.publishableKey,
  });
  if (
    !record(value) ||
    value.accountAddress !== userId ||
    !Array.isArray(value.devices)
  ) {
    throw new Error("Signal Protocol Relay returned an invalid device directory");
  }
  const parsedDevices = value.devices.map((candidate) => {
    if (!record(candidate)) throw new Error("Signal Protocol Relay returned an invalid device directory");
    const device: HostedDeviceDirectoryEntry = {
      deviceId: requiredNumber(candidate, "deviceId"),
      generation: requiredNumber(candidate, "generation"),
      mailboxGeneration: requiredNumber(candidate, "mailboxGeneration"),
    };
    if (device.deviceId < 1 || device.generation < 0 || device.mailboxGeneration < 0)
      throw new Error("Signal Protocol Relay returned an invalid device directory");
    if ("lastSeenAt" in candidate) {
      const lastSeenAt = candidate.lastSeenAt;
      if (lastSeenAt !== null && !Number.isSafeInteger(lastSeenAt))
        throw new Error("Signal Protocol Relay returned an invalid device directory");
      device.lastSeenAt = lastSeenAt as number | null;
    }
    if (typeof candidate.encryptedName === "string") {
      try { device.encryptedName = decodeCanonicalBase64(candidate.encryptedName, "Device name"); } catch { /* absent */ }
    }
    if (Number.isSafeInteger(candidate.linkedAt) && (candidate.linkedAt as number) >= 0)
      device.linkedAt = candidate.linkedAt as number;
    return device;
  });
  for (const key of host.destinationGenerations.keys()) {
    if (key.startsWith(`${userId}\0`)) host.destinationGenerations.delete(key);
  }
  for (const device of parsedDevices) {
    const cacheKey = `${userId}\0${String(device.deviceId)}`;
    host.destinationGenerations.delete(cacheKey);
    while (host.destinationGenerations.size >= 2048) {
      const oldest = host.destinationGenerations.keys().next().value;
      if (oldest === undefined) break;
      host.destinationGenerations.delete(oldest);
    }
    host.destinationGenerations.set(cacheKey, device.mailboxGeneration);
  }
  return parsedDevices;
}


/** Drops the cached mailbox generations of each named account. */
export function forgetDestinationGenerations(host: HostedTransportHost, 
  accounts: readonly { readonly userId: string }[],
): void {
  for (const { userId } of accounts) {
    for (const key of host.destinationGenerations.keys()) {
      if (key.startsWith(`${userId}\0`)) host.destinationGenerations.delete(key);
    }
  }
}


/**
 * The refusal that the Relay would give a declared post whose device the
 * directory does not list: the declared set differs from the directory.
 * The directory read just before it filled the cache for the account.
 */
export function directoryDeviceSetRefusal(host: HostedTransportHost, 
  userId: string,
  declaredDeviceIds: readonly number[],
): DeviceSetRefusal {
  const listed = new Set<number>();
  for (const key of host.destinationGenerations.keys()) {
    if (!key.startsWith(`${userId}\0`)) continue;
    const deviceId = Number(key.slice(userId.length + 1));
    if (
      userId === host.session.canonicalAccountId &&
      deviceId === host.session.deviceId
    )
      continue;
    listed.add(deviceId);
  }
  const declared = new Set(declaredDeviceIds);
  return {
    kind: "mismatch",
    accounts: [
      {
        userId,
        missingDeviceIds: [...listed]
          .filter((id) => !declared.has(id))
          .sort((a, b) => a - b),
        extraDeviceIds: [...declared]
          .filter((id) => !listed.has(id))
          .sort((a, b) => a - b),
      },
    ],
  };
}


export async function fetchSenderCertificate(host: HostedTransportHost, deviceId: number): Promise<string> {
  host.assertCurrentIdentity(host.session.canonicalAccountId, deviceId);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const token = await host.token(attempt > 0);
    const claims = decodeJwtJsonSegment(token.split(".")[1], "Device token");
    if (
      !claims ||
      typeof claims.jti !== "string" ||
      !claims.jti ||
      claims.jti.includes("\0")
    )
      throw new Error("Signal Protocol Relay certificate token is invalid");
    const tokenId = claims.jti;
    const nonce = bytesToUrlSafeBase64(await generateRandomBytes(32));
    try {
      const result = await postJson(
        host.connection,
        "/certificates/issue",
        async () => {
          const proof = await host.deviceAuthentication.signCertificateRequest(
            tokenId,
            nonce,
          );
          if (proof.byteLength !== 64)
            throw new Error("Signal Protocol Relay certificate proof is invalid");
          return {
            publishableKey: host.connection.publishableKey,
            nonce,
            deviceProof: bytesToBase64(proof),
          };
        },
        token,
      );
      if (
        !record(result) ||
        typeof result.senderCertificate !== "string" ||
        decodeCanonicalBase64(result.senderCertificate, "Sender certificate")
          .length === 0
      )
        throw new Error("Signal Protocol Relay certificate response is invalid");
      return result.senderCertificate;
    } catch (error) {
      if (
        attempt > 0 ||
        !(error instanceof HostedSignalProtocolRelayHttpError) ||
        error.code !== "TOKEN_INVALID"
      )
        throw error;
    }
  }
  throw new Error("Signal Protocol Relay certificate request failed");
}


export async function setUnidentifiedAccessKey(host: HostedTransportHost, 
  userId: string,
  accessKey: Uint8Array,
): Promise<void> {
  host.assertCurrentIdentity(userId, host.session.deviceId);
  if (accessKey.byteLength !== 16)
    throw new Error("Signal Protocol Relay access key is invalid");
  const value = await host.authenticatedPost("/anonymous/access-key", {
    publishableKey: host.connection.publishableKey,
    unidentifiedAccessKey: bytesToBase64(accessKey),
  });
  if (value !== undefined)
    throw new Error("Signal Protocol Relay access-key receipt is invalid");
}


export async function sendMultiRecipientUnidentified(host: HostedTransportHost, 
  sentMessageBase64: string,
  auth: SealedSenderAuth,
  timestamp: number,
  deliveryClass: DeliveryClass,
  recipientUserIds?: string[],
  clientMessageId?: string,
  operationEpochMilliseconds?: number,
  contentKind?: ContentKind,
  deviceSets?: readonly { userId: string; deviceIds: readonly number[] }[],
) {
  try {
    return await host.anonymousDelivery.send(
      sentMessageBase64,
      auth,
      timestamp,
      deliveryClass,
      recipientUserIds,
      clientMessageId,
      operationEpochMilliseconds,
      contentKind,
      deviceSets,
    );
  } catch (error) {
    // A refused declared post can name a re-registered device, so the
    // next post reads each named account's mailbox generations again.
    const refusal = deviceSetRefusal(error);
    if (refusal !== undefined)
      forgetDestinationGenerations(host, refusal.accounts);
    throw error;
  }
}


/** Private-package link capability. Detached active authority never persists. */
export async function linkDevice<TTransport extends HostedTransportInstance = HostedTransportInstance>(
  host: HostedTransportHost & {
    readonly createTransport: (
      connection: HostedTransportHost['connection'],
      storage: SignalProtocolLocalStore,
      deviceAuthentication: HostedTransportHost['deviceAuthentication'],
      session: HostedTransportHost['session'],
      persistRefreshedToken?: boolean,
    ) => TTransport;
  },
  request: HostedSignalProtocolRelayManagedDeviceLinkRequest,
  storage: SignalProtocolLocalStore,
): Promise<HostedSignalProtocolRelayTransportResultBase<TTransport> & HostedSignalProtocolRelayManagedDeviceLinkResult> {
  const materialFingerprint = await registrationMaterialFingerprint(
    request.signalIdentity, request.registrationId, request.registrationPreKeys,
  );
  const bodyFor = (body: (tokenId: string) => Promise<JsonRecord>, token: string) => {
    const claims = decodeJwtJsonSegment(token.split('.')[1], 'Device token');
    if (!claims || typeof claims.jti !== 'string' || !claims.jti)
      throw new Error('Signal Protocol Relay returned an invalid device token');
    const tokenId = claims.jti;
    return () => body(tokenId);
  };
  const value = await submitHostedSignalProtocolRelayDeviceLink(request, {
    relayScopeId: host.session.relayScopeId,
    materialFingerprint,
    signalRegistration: signalRegistration(request.signalIdentity, request.registrationId, request.registrationPreKeys),
    post: async (body) => {
      let token = await host.token();
      try {
        return await postJson(host.connection, '/identity/devices/link', bodyFor(body, token), token);
      } catch (error) {
        if (!(error instanceof HostedSignalProtocolRelayHttpError) || error.code !== 'TOKEN_INVALID') throw error;
        token = await host.token(true);
        return postJson(host.connection, '/identity/devices/link', bodyFor(body, token), token);
      }
    },
  });
  const member = await readCurrentMember(host);
  return adoptLinkedDeviceSession({
    connection: host.connection,
    storage,
    deviceAuthentication: request.newDeviceAuthentication,
    value,
    operationId: request.operationId,
    materialFingerprint,
    registrationPreKeys: request.registrationPreKeys,
    accountId: host.session.canonicalAccountId,
    activeDeviceId: host.session.deviceId,
    ...(member === null ? {} : { member }),
    createTransport: host.createTransport,
  });
}


/**
 * @internal The device list of this account, with the name and link time
 * that the Relay keeps for the own account only.
 */
export async function listOwnDevices(host: HostedTransportHost): Promise<readonly HostedDeviceDirectoryEntry[]> {
  return directory(host, host.session.canonicalAccountId);
}


export function statementAssertionRequest(host: HostedTransportHost): {
  readonly environment: 'sandbox' | 'production';
  readonly publishableKey: string;
  readonly purpose: 'refresh';
  readonly assurance: 'normal';
} {
  return {
    environment: host.connection.environment,
    publishableKey: host.connection.publishableKey,
    purpose: 'refresh',
    assurance: 'normal',
  };
}


export async function readCurrentMember(host: HostedTransportHost): Promise<MemberIdentityEcho | null> {
  return readStoredMemberIdentity(
    host.storage,
    await hostedSignalProtocolRelayAccountScopeDigest(host.connection),
  );
}


export async function resolveMembers(host: HostedTransportHost, 
  subjects: readonly string[],
): Promise<readonly MemberResolveResult[]> {
  const value = await host.authenticatedPost("/identity/members/resolve", {
    publishableKey: host.connection.publishableKey,
    subjects,
  });
  const parsed = parseMemberResolveResults(value, subjects);
  if (!parsed) {
    throw new Error(
      "Signal Protocol Relay returned an invalid member lookup result",
    );
  }
  return parsed;
}


export async function issueMemberStatement(host: HostedTransportHost, 
  assertion: string,
  shouldCommit?: () => boolean,
): Promise<HostedSignalProtocolRelayMemberStatement> {
  const localGeneration = ++host.memberStatementPersistGeneration;
  const assertionDigest = bytesToUrlSafeBase64(
    await sha256(stringToBytes(assertion)),
  );
  const issuedAtSeconds = Math.floor(Date.now() / 1_000);
  const challenge = await sha256(
    concatBytes(
      stringToBytes("signal-relay-member-statement-challenge-v1\0"),
      text(host.session.relayScopeId),
      text(host.session.canonicalAccountId),
      uint32be(host.session.deviceId),
      uint32be(host.session.generation),
      text(assertionDigest),
      uint32be(issuedAtSeconds),
    ),
  );
  const proof = await host.deviceAuthentication.signChallenge(challenge);
  if (proof.byteLength !== 64) {
    throw new Error(
      "Signal Protocol Relay member statement proof is invalid",
    );
  }
  const value = await host.authenticatedPost("/identity/statement", {
    assertion,
    deviceProof: bytesToBase64(proof),
    issuedAtSeconds,
    publishableKey: host.connection.publishableKey,
  });
  const parsed = parseHostedMemberStatement(value);
  if (!parsed) {
    throw new Error(
      "Signal Protocol Relay returned an invalid member identity statement",
    );
  }
  try {
    await verifyMemberStatement(parsed, {
      expectedAccountAddress: host.session.canonicalAccountId,
      revokedIssuerKeyIds: host.connection.certificateTrust.revokedIssuerKeyIds,
      signalRelayScopeId: host.connection.relayScopeId,
      trustRoots: host.connection.certificateTrust.trustRoots,
    });
  } catch {
    throw new Error(
      "Signal Protocol Relay returned an invalid member identity statement",
    );
  }
  const scopeDigest = await hostedSignalProtocolRelayAccountScopeDigest(
    host.connection,
  );
  const persist = host.memberIdentityPersistChain.then(async () => {
    if (
      shouldCommit !== undefined
        ? !shouldCommit()
        : localGeneration < host.memberStatementPersistGeneration
    ) {
      return;
    }
    await writeStoredMemberIdentity(host.storage, scopeDigest, parsed.member);
  });
  host.memberIdentityPersistChain = persist.catch(() => undefined);
  await persist;
  return parsed;
}


export async function getDevices(host: HostedTransportHost, userId: string): Promise<DeviceInfo[]> {
  return (await directory(host, userId)).map((device) => ({
    deviceId: device.deviceId,
    registered: true,
    linked: device.deviceId > 1,
    enabled: true,
    ...(device.lastSeenAt === undefined ? {} : { lastSeenAt: device.lastSeenAt }),
  }));
}


export async function getActiveDevices(host: HostedTransportHost, userId: string): Promise<GroupMemberDevice[]> {
  return (await directory(host, userId)).map((device) => ({
    userId,
    deviceId: device.deviceId,
  }));
}


export async function registerDevice(host: HostedTransportHost, 
  _userId: string,
  _device: DeviceRegistration,
): Promise<number> {
  unsupported("direct device registration");
}

export async function removeDevice(host: HostedTransportHost, _userId: string, _deviceId: number): Promise<void> {
  unsupported("direct device removal");
}
