import { HostedSignalProtocolRelayHttpError } from '../hosted-http-error';
import { bytesToUrlSafeBase64 } from '../../../internal/crypto';
import type {
  RemoteObjectDownload,
  RemoteObjectDownloadRequest,
  RemoteObjectUpload,
  RemoteObjectUploadReceipt,
  RemoteObjectUploadRequest,
  SignalProtocolRemoteObjectStore,
} from '../../../remote/object-store';
import { RemoteObjectUploadError } from '../../../remote/object-store';
import { signalRelayProtocolHeaders } from '../../signal-relay-wire/signal-relay-protocol';
import { identifiedEndpoint, record } from '../../signal-relay-wire/signal-relay-http';
import { decodeBase64Url } from '../provisioning/hosted-registration-material';
import { requiredNumber, requiredString, tokenExpiration, type HostedTransportHost } from './session-auth';


export function uploadError(host: HostedTransportHost, 
  error: unknown,
  phase: "admission" | "settlement",
): unknown {
  if (!(error instanceof HostedSignalProtocolRelayHttpError)) return error;
  switch (error.code) {
    case "UPLOAD_EXPIRED":
      return new RemoteObjectUploadError("upload-expired");
    case "UPLOAD_CLOCK_SKEW":
      return new RemoteObjectUploadError("upload-clock-skew");
    case "PERIOD_CLOSED":
      // Accepted work can still require settlement repair. Do not terminalize it here.
      return phase === "admission"
        ? new RemoteObjectUploadError("upload-admission-closed")
        : error;
    case "NOT_FOUND":
      return new RemoteObjectUploadError("upload-unavailable");
    case "RETRY_CONFLICT":
      return new RemoteObjectUploadError("upload-identity-conflict");
    case "AUTHORITY_OVERRIDE":
    case "AUTHORITY_DENIED":
    case "SCOPE_MISMATCH":
      return new RemoteObjectUploadError("upload-rejected");
    default:
      return error;
  }
}


export async function commitObjectUpload(host: HostedTransportHost, 
  objectId: string,
): Promise<RemoteObjectUploadReceipt> {
  const value = await host.authenticatedPost("/objects/commit-upload", {
    objectId,
    publishableKey: host.connection.publishableKey,
  });
  if (
    !record(value) ||
    value.available !== true ||
    value.objectId !== objectId
  ) {
    throw new Error("Signal Protocol Relay returned an invalid upload receipt");
  }
  const contentLength = requiredNumber(value, "contentLength");
  const digest = decodeBase64Url(
    requiredString(value, "digest"),
    "Attachment digest",
  );
  if (
    !Number.isSafeInteger(contentLength) ||
    contentLength < 0 ||
    digest.length !== 32
  ) {
    throw new Error("Signal Protocol Relay returned an invalid upload receipt");
  }
  return { objectId, contentLength, digest };
}


export async function createObjectUpload(host: HostedTransportHost, 
  input: RemoteObjectUploadRequest,
): Promise<RemoteObjectUpload> {
  if (
    !(input.readCapabilityDigest instanceof Uint8Array) ||
    input.readCapabilityDigest.length !== 32
  )
    throw new Error(
      "The hosted attachment requires a read-capability commitment.",
    );
  const value = await host.authenticatedPost("/objects/authorize-upload", {
    contentLength: input.contentLength,
    digest: bytesToUrlSafeBase64(input.digest),
    readCapabilityDigest: bytesToUrlSafeBase64(input.readCapabilityDigest),
    publishableKey: host.connection.publishableKey,
    requestId: input.requestId,
    preparedAt: input.preparedAt,
  });
  if (!record(value) || !record(value.headers)) {
    throw new Error("Signal Protocol Relay returned an invalid upload grant");
  }
  return {
    expiresAt: requiredNumber(value, "expiresAt"),
    headers: Object.fromEntries(
      Object.entries(value.headers).map(([name, header]) => {
        if (typeof header !== "string")
          throw new Error("Signal Protocol Relay returned an invalid upload grant");
        return [name, header];
      }),
    ),
    objectId: requiredString(value, "objectId"),
    protocol: "put",
    uploadUrl: requiredString(value, "uploadUrl"),
  };
}


export async function createObjectDownload(host: HostedTransportHost, 
  input: RemoteObjectDownloadRequest,
): Promise<RemoteObjectDownload> {
  if (
    input.readCapability === undefined ||
    !/^[A-Za-z0-9_-]{43}$/.test(input.readCapability)
  )
    throw new Error("The hosted attachment requires its read capability.");
  const token = await host.token();
  return {
    downloadUrl: `${identifiedEndpoint(host.connection)}/objects/download`,
    expiresAt: tokenExpiration(token, host.session) * 1_000,
    headers: {
      authorization: `Bearer ${token}`,
      ...signalRelayProtocolHeaders(),
      "x-open-e2ee-publishable-key": host.connection.publishableKey,
      "x-open-e2ee-object-id": input.objectId,
      "x-open-e2ee-attachment-capability": input.readCapability,
    },
  };
}

export function createHostedObjectStore(host: HostedTransportHost): SignalProtocolRemoteObjectStore {
  return {
  createUpload: async (input) => {
    try {
      return await createObjectUpload(host, input);
    } catch (error) {
      throw uploadError(host, error, "admission");
    }
  },
  createDownload: async (input) => createObjectDownload(host, input),
  abandonUpload: async ({ requestId, preparedAt }) => {
    const result = await host.authenticatedPost("/objects/abandon-upload", {
      requestId,
      preparedAt,
      publishableKey: host.connection.publishableKey,
    });
    if (
      !record(result) ||
      result.abandoned !== true ||
      Object.keys(result).length !== 1
    )
      throw new Error("The upload abandonment receipt is invalid.");
  },
  completeUpload: async ({ objectId }) => {
    try {
      await commitObjectUpload(host, objectId);
    } catch (error) {
      throw uploadError(host, error, "settlement");
    }
  },
  reconcileUpload: async ({ objectId }) => {
    try {
      return await commitObjectUpload(host, objectId);
    } catch (error) {
      if (
        error instanceof HostedSignalProtocolRelayHttpError &&
        error.code === "UPLOAD_INCOMPLETE"
      )
        return null;
      throw uploadError(host, error, "settlement");
    }
  },
  deleteObject: async ({ objectId }) => {
    await host.authenticatedPost("/objects/delete", {
      objectId,
      publishableKey: host.connection.publishableKey,
    });
  },
};

}
