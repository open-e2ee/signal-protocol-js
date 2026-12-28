import { HostedSignalProtocolRelayHttpError } from '../hosted-http-error';
import type {
  AccountIdentityProvisioning,
  AccountIdentityRotation,
  PreKeyBundle,
  PreKeyInventory,
  PreKeyPublicationPlan,
  PreKeyUpload,
} from '../../../remote/signal-relay/types';
import { withPreKeyPublicationLock } from '../hosted-session-lock';
import type { CompositeIdentityV1, IdentityType } from '../../../keys/types';
import { createCompositeIdentityV1, decodeCompositeIdentityV1, encodeCompositeIdentityV1 } from '../../../keys/identity';
import type { PublicKey, Signature } from '../../../keys';
import {
  applyPreKeyUploads,
  parseHostedPreKeyStatus,
  publicationMatchesStatus,
  registrationPreKey,
  statusPreKeys,
  storedPreKey,
  storedPublication,
  type HostedPreKeyStatus,
  type StoredHostedPendingPreKeyPublication,
} from '../hosted-prekey-publication';
import { record } from '../../signal-relay-wire/signal-relay-http';
import {
  decodeCanonicalBase64,
  equalBytes,
  registrationMaterialFingerprint,
  signalRegistration,
} from '../provisioning/hosted-registration-material';
import {
  inventoryFromStatus,
  unsupported,
  requiredNumber,
  requiredString,
  type HostedTransportHost,
} from './session-auth';


/**
 * A prekey read addressed by the destination mailbox generation, because
 * the Relay names each device's prekey object by that generation. The own
 * device reads the session. Another device reads the directory cache and
 * fills it on a miss. A recovery moves a device to a new generation, so a
 * cached generation that the Relay no longer serves is read again from the
 * directory once.
 */
export async function prekeyPost(host: HostedTransportHost, 
  path: "/prekeys/consume" | "/prekeys/status",
  userId: string,
  deviceId: number,
  identityType: IdentityType,
): Promise<unknown> {
  const own =
    userId === host.session.canonicalAccountId &&
    deviceId === host.session.deviceId;
  const key = `${userId}\0${String(deviceId)}`;
  const cached = !own && host.destinationGenerations.has(key);
  const post = async (): Promise<unknown> => {
    if (!own && !host.destinationGenerations.has(key))
      await host.lookUpDestinations(userId);
    const generation = own
      ? host.session.mailboxGeneration
      : host.destinationGenerations.get(key);
    if (generation === undefined) {
      throw new HostedSignalProtocolRelayHttpError(
        404,
        "NOT_FOUND",
        "Signal Protocol Relay destination device does not exist",
      );
    }
    return host.authenticatedPost(path, {
      accountAddress: userId,
      deviceId,
      identityType,
      mailboxGeneration: generation,
      publishableKey: host.connection.publishableKey,
    });
  };
  try {
    return await post();
  } catch (error) {
    if (
      !cached ||
      !(error instanceof HostedSignalProtocolRelayHttpError) ||
      error.code !== "NOT_FOUND"
    ) {
      throw error;
    }
    host.destinationGenerations.delete(key);
    return post();
  }
}


export async function prekeyStatus(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  identityType: IdentityType = "aci",
): Promise<HostedPreKeyStatus> {
  if (identityType !== "aci") unsupported("PNI prekey authority");
  return parseHostedPreKeyStatus(
    await prekeyPost(host, "/prekeys/status", userId, deviceId, identityType),
  );
}


export async function currentIdentity(host: HostedTransportHost): Promise<{
  identity: CompositeIdentityV1;
  registrationId: number;
}> {
  const identity = await host.storage.getIdentityKey("aci");
  if (!identity)
    throw new Error("Signal Protocol Relay local Signal identity is unavailable");
  return {
    identity: createCompositeIdentityV1(identity),
    registrationId: identity.registrationId,
  };
}


export async function acceptPublicationStatus(host: HostedTransportHost, status: HostedPreKeyStatus): Promise<void> {
  const publication = storedPublication(status.authorityGeneration, status.materialFingerprint, status.currentOperationId, status.publicationRevision, statusPreKeys(status));
  await host.updateSession((current) => ({ ...current, preKeyPublication: publication, pendingPreKeyPublication: null }));
}


/**
 * One publication under the account's publication fence. The plan sees the
 * inventory from the status read that opens the fence, so its decision and
 * the publication share one observation. An empty plan with no pending
 * publication returns after that one read.
 */
export async function publishCurrentPrekeys(host: HostedTransportHost, 
  plan: PreKeyPublicationPlan,
): Promise<void> {
  await withPreKeyPublicationLock(
    host.storage,
    host.session.canonicalAccountId,
    host.session.deviceId,
    async () => {
      const current = await currentIdentity(host);
      let status = await prekeyStatus(host, 
        host.session.canonicalAccountId,
        host.session.deviceId,
      );
      if (
        status.authorityGeneration !== host.session.generation ||
        status.registrationId !== current.registrationId ||
        !equalBytes(
          status.identityPublicMaterial,
          encodeCompositeIdentityV1(current.identity),
        )
      ) {
        throw new Error(
          "Signal Protocol Relay prekey publication authority does not match local state",
        );
      }
      const pending = host.session.pendingPreKeyPublication;
      let retryPending: StoredHostedPendingPreKeyPublication | undefined;
      if (pending !== null) {
        if (
          status.currentOperationId === pending.operationId &&
          status.materialFingerprint === pending.materialFingerprint &&
          status.publicationRevision === pending.predecessorRevision + 1
        ) {
          await acceptPublicationStatus(host, status);
        } else if (
          !publicationMatchesStatus(host.session.preKeyPublication, status) ||
          status.publicationRevision !== pending.predecessorRevision
        ) {
          throw new Error(
            "Signal Protocol Relay prekey publication state is newer than local state",
          );
        } else retryPending = pending;
      } else if (
        !publicationMatchesStatus(host.session.preKeyPublication, status)
      ) {
        throw new Error(
          "Signal Protocol Relay prekey publication state is newer than local state",
        );
      }

      const uploads = await plan(inventoryFromStatus(status));
      if (uploads.length === 0 && retryPending === undefined) return;
      const target =
        retryPending === undefined
          ? applyPreKeyUploads(statusPreKeys(status), uploads)
          : {
              oneTimePreKeys:
                retryPending.oneTimePreKeys.map(registrationPreKey),
              signedPreKeys:
                retryPending.signedPreKeys.map(registrationPreKey),
            };
      const fingerprint = await registrationMaterialFingerprint(
        current.identity,
        current.registrationId,
        target,
      );
      if (retryPending !== undefined) {
        const repeatedFingerprint = await registrationMaterialFingerprint(
          current.identity,
          current.registrationId,
          applyPreKeyUploads(target, uploads),
        );
        if (repeatedFingerprint !== retryPending.materialFingerprint) {
          throw new Error(
            "A different Signal Protocol Relay prekey publication is already pending",
          );
        }
      }
      if (fingerprint === status.materialFingerprint) {
        await acceptPublicationStatus(host, status);
        return;
      }
      if (
        retryPending !== undefined &&
        fingerprint !== retryPending.materialFingerprint
      ) {
        throw new Error("Stored Signal Protocol Relay prekey publication is invalid");
      }
      const operationId = retryPending?.operationId ?? fingerprint;
      const predecessorRevision =
        retryPending?.predecessorRevision ?? status.publicationRevision;
      await host.updateSession((current) => ({
        ...current,
        pendingPreKeyPublication: {
          materialFingerprint: fingerprint,
          oneTimePreKeys: target.oneTimePreKeys.map(storedPreKey),
          operationId,
          predecessorRevision,
          signedPreKeys: target.signedPreKeys.map(storedPreKey),
        },
      }));
      const result = await host.authenticatedPost("/prekeys/publish", {
        operationId,
        predecessorRevision,
        publishableKey: host.connection.publishableKey,
        signalRegistration: signalRegistration(
          current.identity,
          current.registrationId,
          target,
        ),
      });
      if (
        !record(result) ||
        result.published !== true ||
        requiredNumber(result, "publicationRevision") !==
          predecessorRevision + 1
      ) {
        throw new Error(
          "Signal Protocol Relay returned an invalid prekey publication",
        );
      }
      status = await prekeyStatus(host, 
        host.session.canonicalAccountId,
        host.session.deviceId,
      );
      if (
        status.currentOperationId !== operationId ||
        status.materialFingerprint !== fingerprint ||
        status.publicationRevision !== result.publicationRevision ||
        status.authorityGeneration !== host.session.generation
      ) {
        throw new Error(
          "Signal Protocol Relay returned an invalid prekey publication",
        );
      }
      await acceptPublicationStatus(host, status);
    },
  );
}


export async function provisionIdentityKey(host: HostedTransportHost, 
  request: AccountIdentityProvisioning,
): Promise<void> {
  host.assertCurrentIdentity(
    request.userId,
    request.deviceId,
    request.identityType,
  );
  const status = await prekeyStatus(host, 
    request.userId,
    request.deviceId,
    request.identityType,
  );
  if (
    status.registrationId !== request.registrationId ||
    !equalBytes(
      status.identityPublicMaterial,
      encodeCompositeIdentityV1(request.identity),
    )
  ) {
    throw new Error(
      "Signal Protocol Relay canonical Signal identity does not match local state",
    );
  }
}


export async function getIdentityKey(host: HostedTransportHost, 
  userId: string,
  identityType: IdentityType = "aci",
): Promise<CompositeIdentityV1 | null> {
  let identity: CompositeIdentityV1;
  try {
    identity = decodeCompositeIdentityV1(
      (await prekeyStatus(host, userId, 1, identityType))
        .identityPublicMaterial,
    );
  } catch (error) {
    if (error instanceof HostedSignalProtocolRelayHttpError && error.code === "NOT_FOUND")
      return null;
    throw error;
  }
  if (identityType === "aci") host.fetchedContactIdentity(userId, identity);
  return identity;
}


export async function uploadPreKeys(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  keys: PreKeyUpload[],
  identityType: IdentityType = "aci",
): Promise<void> {
  host.assertCurrentIdentity(userId, deviceId, identityType);
  await publishCurrentPrekeys(host, async () => keys);
}


export async function fetchPreKeyBundle(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  _fetcherUserId?: string,
  identityType: IdentityType = "aci",
): Promise<PreKeyBundle | null> {
  if (identityType !== "aci") unsupported("PNI prekey authority");
  let value: unknown;
  try {
    value = await prekeyPost(host, 
      "/prekeys/consume",
      userId,
      deviceId,
      identityType,
    );
  } catch (error) {
    if (error instanceof HostedSignalProtocolRelayHttpError && error.code === "NOT_FOUND")
      return null;
    throw error;
  }
  if (
    !record(value) ||
    !Array.isArray(value.signedPreKeys) ||
    !Array.isArray(value.oneTimePreKeys)
  ) {
    throw new Error("Signal Protocol Relay returned an invalid prekey bundle");
  }
  const signed = value.signedPreKeys.map((candidate) => {
    if (!record(candidate))
      throw new Error("Signal Protocol Relay returned an invalid prekey bundle");
    return {
      algorithm: requiredString(candidate, "algorithm"),
      keyId: requiredNumber(candidate, "keyId"),
      publicKey: requiredString(candidate, "publicKey"),
      signature: requiredString(candidate, "signature"),
    };
  });
  const oneTime = value.oneTimePreKeys.map((candidate) => {
    if (!record(candidate))
      throw new Error("Signal Protocol Relay returned an invalid prekey bundle");
    return {
      algorithm: requiredString(candidate, "algorithm"),
      keyId: requiredNumber(candidate, "keyId"),
      publicKey: requiredString(candidate, "publicKey"),
      ...(candidate.signature === undefined
        ? {}
        : { signature: requiredString(candidate, "signature") }),
    };
  });
  const ecSigned = signed.find((key) => key.algorithm === "ec-x25519");
  const kemSigned = signed.find((key) => key.algorithm === "kem-ml-kem-1024");
  if (!ecSigned || !kemSigned)
    throw new Error("Signal Protocol Relay returned an invalid prekey bundle");
  const ecOneTime = oneTime.find((key) => key.algorithm === "ec-x25519");
  const kemOneTime = oneTime.find(
    (key) => key.algorithm === "kem-ml-kem-1024",
  );
  const registrationId = requiredNumber(value, "registrationId");
  const identity = decodeCompositeIdentityV1(
    decodeCanonicalBase64(value.identityPublicMaterial, "Signal identity"),
  );
  host.fetchedContactIdentity(userId, identity);
  return {
    deviceId,
    registrationId,
    identity,
    ecSignedPreKey: {
      keyId: ecSigned.keyId,
      publicKey: ecSigned.publicKey as PublicKey,
      signature: ecSigned.signature as Signature,
    },
    ecOneTimePreKey: ecOneTime
      ? {
          keyId: ecOneTime.keyId,
          publicKey: ecOneTime.publicKey as PublicKey,
        }
      : null,
    kemLastResortPreKey: {
      keyId: kemSigned.keyId,
      publicKey: kemSigned.publicKey as PublicKey,
      signature: kemSigned.signature as Signature,
    },
    kemOneTimePreKey: kemOneTime
      ? {
          keyId: kemOneTime.keyId,
          publicKey: kemOneTime.publicKey as PublicKey,
          signature: kemOneTime.signature as Signature,
        }
      : null,
  };
}


export async function getPreKeyInventory(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  identityType: IdentityType = "aci",
): Promise<PreKeyInventory> {
  return inventoryFromStatus(
    await prekeyStatus(host, userId, deviceId, identityType),
  );
}


export async function publishPlannedPreKeys(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  plan: PreKeyPublicationPlan,
  identityType: IdentityType = "aci",
): Promise<void> {
  host.assertCurrentIdentity(userId, deviceId, identityType);
  await publishCurrentPrekeys(host, plan);
}


export async function getPreKeyCount(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  type: "ec" | "kem",
  identityType: IdentityType = "aci",
): Promise<number> {
  const status = await prekeyStatus(host, userId, deviceId, identityType);
  return (
    status.oneTimePreKeyCounts[
      type === "ec" ? "ec-x25519" : "kem-ml-kem-1024"
    ] ?? 0
  );
}


export async function getEcSignedPreKeyMetadata(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  identityType: IdentityType = "aci",
) {
  return (await getPreKeyInventory(host, userId, deviceId, identityType))
    .ecSignedPreKey;
}


export async function getKemLastResortPreKeyMetadata(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  identityType: IdentityType = "aci",
) {
  return (await getPreKeyInventory(host, userId, deviceId, identityType))
    .kemLastResortPreKey;
}


export async function clearStaleKemPreKeys(host: HostedTransportHost, 
  userId: string,
  deviceId: number,
  identityType: IdentityType = "aci",
): Promise<{ cleared: number }> {
  host.assertCurrentIdentity(userId, deviceId, identityType);
  const value = await host.authenticatedPost("/prekeys/clear-stale-kem", {
    publishableKey: host.connection.publishableKey,
  });
  if (!record(value))
    throw new Error("Signal Protocol Relay returned an invalid prekey result");
  return { cleared: requiredNumber(value, "cleared") };
}


export async function rotateIdentityKey(host: HostedTransportHost, 
  _request: AccountIdentityRotation,
): Promise<void> {
  unsupported("identity rotation outside the hosted recovery flow");
}
