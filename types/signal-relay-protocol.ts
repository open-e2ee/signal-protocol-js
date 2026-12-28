/**
 * The Signal Protocol Relay protocol version that this SDK speaks, and its
 * HTTP/WebSocket carrier constants.
 */

/**
 * The Relay protocol version that this SDK speaks. Each request and each
 * socket of a client offers it.
 */
export const RELAY_PROTOCOL_VERSION = 3;

/**
 * The first Relay protocol version. A request without the header is this
 * version. This SDK does not speak it.
 */
export const FIRST_RELAY_PROTOCOL_VERSION = 1;

/** The subprotocol token that the socket offers and the Relay must echo. */
export const SIGNAL_RELAY_PROTOCOL_TOKEN = `signal-relay.v${RELAY_PROTOCOL_VERSION}`;

/** The prefix of the subprotocol entry that carries the device token. */
export const SIGNAL_RELAY_AUTH_PROTOCOL_PREFIX = "signal-relay.auth.";

/** The HTTP header that carries the version. */
const SIGNAL_RELAY_PROTOCOL_HEADER = "x-signal-relay-protocol";

/** The headers that put the protocol version on an HTTP request. */
export function signalRelayProtocolHeaders(): Record<string, string> {
  return { [SIGNAL_RELAY_PROTOCOL_HEADER]: String(RELAY_PROTOCOL_VERSION) };
}
