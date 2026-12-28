/**
 * The Relay protocol version that this SDK speaks, and its carriers.
 *
 * The mailbox socket offers the version as a subprotocol token, because a
 * browser `WebSocket` cannot set headers, and the Relay must echo it. Each
 * public HTTP route except the connection document carries the version in a
 * header. The header is `x-signal-relay-protocol`, the token is
 * `signal-relay.v<N>`, and the device token entry is `signal-relay.auth.`.
 *
 * A Relay that no longer serves the version refuses it with
 * `UPGRADE_REQUIRED`: close code 4426 on the socket, and the body code on
 * HTTP. That refusal is terminal for this SDK. A Relay that does not serve
 * the version yet refuses it with the retryable `PROTOCOL_UNSUPPORTED`:
 * close code 4400 on the socket, and the body code on HTTP. The Relay
 * refuses the version before it reads the request, so the refused request
 * had no effect.
 *
 * The SDK offers only `RELAY_PROTOCOL_VERSION`. It does not offer another
 * version after a refusal.
 */
import { stringToBytes } from "../../internal/crypto";
import { HostedSignalProtocolRelayHttpError } from "../../types/errors-signal-relay-http";
import {
  FIRST_RELAY_PROTOCOL_VERSION,
  RELAY_PROTOCOL_VERSION,
  SIGNAL_RELAY_AUTH_PROTOCOL_PREFIX,
  SIGNAL_RELAY_PROTOCOL_TOKEN,
  signalRelayProtocolHeaders,
} from "../../types/signal-relay-protocol";

export {
  RELAY_PROTOCOL_VERSION,
  SIGNAL_RELAY_AUTH_PROTOCOL_PREFIX,
  SIGNAL_RELAY_PROTOCOL_TOKEN,
  signalRelayProtocolHeaders,
};

/**
 * The labels of the device proofs that the SDK signs. Each label ends in a
 * NUL byte.
 */
export interface SignalProtocolRelayProofLabels {
  /** Prefixes each device challenge that the device key signs. */
  readonly deviceAuthentication: Uint8Array;
  /** Starts the challenge of a device link. */
  readonly deviceLinkChallenge: Uint8Array;
  /** Starts the challenge of a device token renewal. */
  readonly deviceTokenRefreshChallenge: Uint8Array;
  /** Starts the challenge of a recovery. */
  readonly recoveryChallenge: Uint8Array;
  /** Starts the challenge of a registration. */
  readonly registrationChallenge: Uint8Array;
  /** Prefixes a sender certificate request that the device key signs. */
  readonly senderCertificateRequest: Uint8Array;
}

/** The proof labels of `RELAY_PROTOCOL_VERSION`. */
export const SIGNAL_RELAY_PROOF_LABELS: SignalProtocolRelayProofLabels = {
  deviceAuthentication: stringToBytes("signal-relay-device-authentication-v2\0"),
  deviceLinkChallenge: stringToBytes("signal-relay-device-link-challenge-v2\0"),
  deviceTokenRefreshChallenge: stringToBytes(
    "signal-relay-device-token-refresh-challenge-v2\0",
  ),
  recoveryChallenge: stringToBytes("signal-relay-recovery-challenge-v2\0"),
  registrationChallenge: stringToBytes("signal-relay-registration-challenge-v2\0"),
  senderCertificateRequest: stringToBytes(
    "signal-relay-sender-certificate-request-v2\0",
  ),
};

/**
 * The Relay no longer serves the protocol version of this SDK. The same
 * request fails again until the application ships a newer SDK, so the SDK
 * does not retry it. The mailbox subscription stops with the reason
 * `upgrade-required` for the same refusal on its socket.
 */
export class HostedSignalProtocolRelayUpgradeRequiredError extends Error {
  /** The optional reference of the HTTP response that refused this request. */
  declare public readonly requestId?: string;
  public readonly code = "UPGRADE_REQUIRED";
  /** The HTTP status of the refusal, 426 from a current Relay. */
  public readonly status: number;
  /** Always false: only a newer SDK can send the request again. */
  public readonly retryable = false;

  /**
   * @param status - The HTTP status of the refusal.
   * @param version - The Relay protocol version that the client sent. The
   * message names it. Without it, the message names version 1.
   */
  public constructor(status: number, version?: number) {
    super(
      `The Relay no longer accepts Relay protocol version ${version ?? FIRST_RELAY_PROTOCOL_VERSION}. Update the SDK.`,
    );
    this.name = "HostedSignalProtocolRelayUpgradeRequiredError";
    this.status = status;
  }
}

/**
 * The refusal of `RELAY_PROTOCOL_VERSION`, the version that each request of
 * this SDK sends, at the HTTP `status`.
 */
export function signalRelayUpgradeRequired(
  status: number,
): HostedSignalProtocolRelayUpgradeRequiredError {
  return new HostedSignalProtocolRelayUpgradeRequiredError(status, RELAY_PROTOCOL_VERSION);
}

/**
 * Throws `HostedSignalProtocolRelayUpgradeRequiredError` when a Relay error body has the
 * code `UPGRADE_REQUIRED`, at any error status. The body code is the
 * contract, not the status. The error names `RELAY_PROTOCOL_VERSION`, the
 * protocol version that the request sent.
 */
export function throwIfUpgradeRequired(status: number, body: unknown): void {
  if (
    typeof body === "object" &&
    body !== null &&
    "error" in body &&
    typeof body.error === "object" &&
    body.error !== null &&
    "code" in body.error &&
    body.error.code === "UPGRADE_REQUIRED"
  )
    throw signalRelayUpgradeRequired(status);
}

/**
 * Throws the retryable `HostedSignalProtocolRelayHttpError` with the code
 * `PROTOCOL_UNSUPPORTED` when a Relay error body has that code. It is the
 * error that an identified HTTP route gives for the same answer. The Relay
 * sends it for a version above the newest one that it serves, and it can
 * serve the version later, so the refusal is always retryable.
 */
export function throwIfProtocolUnsupported(status: number, body: unknown): void {
  if (
    typeof body !== "object" ||
    body === null ||
    !("error" in body) ||
    typeof body.error !== "object" ||
    body.error === null ||
    !("code" in body.error) ||
    body.error.code !== "PROTOCOL_UNSUPPORTED"
  )
    return;
  const message =
    "message" in body.error && typeof body.error.message === "string"
      ? body.error.message
      : "Signal Protocol Relay request failed";
  throw markSignalProtocolRelayAnswerVersion(
    new HostedSignalProtocolRelayHttpError(status, "PROTOCOL_UNSUPPORTED", message, {
      retryable: true,
    }),
  );
}

/** The protocol version of the request that each Relay error answers. */
const answerVersions = new WeakMap<object, number>();

/**
 * Record that `error` is the Relay's answer to a request that sent protocol
 * `version`, which is `RELAY_PROTOCOL_VERSION` by default. The meaning of
 * some codes depends on that version. Returns the same error.
 */
export function markSignalProtocolRelayAnswerVersion<T extends object>(
  error: T,
  version: number = RELAY_PROTOCOL_VERSION,
): T {
  answerVersions.set(error, version);
  return error;
}

/**
 * The protocol version of the request that a Relay error answers, or
 * undefined when no hosted carrier marked the error. A custom relay marks
 * no error.
 */
export function signalRelayAnswerVersion(error: unknown): number | undefined {
  return error !== null && typeof error === "object"
    ? answerVersions.get(error)
    : undefined;
}

/**
 * The route of a declared post that the Relay accepted without checking its
 * device set.
 */
export type SignalProtocolRelayProtocolRoute =
  | "identified-direct"
  | "anonymous-direct"
  | "anonymous-group";

/** The code of a Relay answer that does not follow the device-set contract. */
export type SignalProtocolRelayProtocolErrorCode = "DEVICE_SET_UNCHECKED";

/**
 * A Relay accepted a declared post without the `deviceSetChecked` mark. The
 * send is delivered and its result does not change, because a second post
 * could deliver the message twice. The client reports the error once for the
 * send through `onRelayProtocolError`. A sync payload of a method such as
 * `syncReadToLinkedDevices` has no send ID, so its error has no
 * `clientMessageId`.
 */
export class SignalProtocolRelayProtocolError extends Error {
  override readonly name = "SignalProtocolRelayProtocolError";

  constructor(
    readonly code: SignalProtocolRelayProtocolErrorCode,
    readonly clientMessageId: string | undefined,
    readonly route: SignalProtocolRelayProtocolRoute,
  ) {
    super("The Relay accepted a declared post without comparing its device set");
  }
}

const signalRelayProtocolErrors = new WeakMap<object, SignalProtocolRelayProtocolError>();

/** Mark a send result with the protocol error of its send. */
export function markSignalProtocolRelayProtocolError<T extends object>(
  result: T,
  error: SignalProtocolRelayProtocolError,
): T {
  if (!signalRelayProtocolErrors.has(result)) signalRelayProtocolErrors.set(result, error);
  return result;
}

/** The protocol error that a send result is marked with, if any. */
export function signalRelayProtocolErrorOf(
  result: unknown,
): SignalProtocolRelayProtocolError | undefined {
  return result !== null && typeof result === "object"
    ? signalRelayProtocolErrors.get(result)
    : undefined;
}
