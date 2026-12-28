import { utf8Decode } from '../../internal/platform';
import type { SignalProtocolClientCompositionOptions } from '../compose';
import type { HostedSignalProtocolRelayConnection } from './hosted-connection';
import { withSignalProtocolRelayRequestDeadline } from '../signal-relay-wire/signal-relay-request-deadline';
import {
  signalRelayProtocolHeaders,
  throwIfProtocolUnsupported,
  throwIfUpgradeRequired,
} from '../signal-relay-wire/signal-relay-protocol';
import {
  EndorsementManager,
  type EndorsementCacheStore,
} from '../groups/endorsement-manager';
import { verifyGroupAuthority } from '../../internal/groups/authority-certificate';
import { decodeGroupTrustRoot } from '../../internal/groups/trust-root';
import type { GroupAuthority } from '../groups/group-authority';

type GroupOptions = NonNullable<
  SignalProtocolClientCompositionOptions['groups']
>;
export type HostedGroupOptions = Pick<GroupOptions, 'profileKey' | 'store'> & {
  readonly endorsementCache?: EndorsementCacheStore;
};

async function fetchAuthority(connection: HostedSignalProtocolRelayConnection) {
  const buffer = await withSignalProtocolRelayRequestDeadline(async (signal) => {
    const response = await fetch(
      `${connection.protocolEndpoint}/groups/authority`,
      {
        method: 'POST',
        credentials: 'omit',
        redirect: 'error',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          ...signalRelayProtocolHeaders(),
        },
        body: JSON.stringify({ publishableKey: connection.publishableKey }),
        signal,
      }
    );
    let body: Uint8Array;
    if (typeof response.body?.getReader === 'function') {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let length = 0;
      try {
        for (;;) {
          const part = await reader.read();
          if (part.done) break;
          length += part.value.length;
          if (length > 8192) {
            await reader.cancel();
            throw new Error(
              response.ok
                ? 'Managed group authority exceeds its size limit'
                : 'Managed group authority is unavailable'
            );
          }
          chunks.push(part.value);
        }
      } finally {
        reader.releaseLock();
      }
      body = new Uint8Array(length);
      let offset = 0;
      for (const part of chunks) {
        body.set(part, offset);
        offset += part.length;
      }
    } else if (typeof response.arrayBuffer === 'function') {
      // React Native and Expo fetch omit response body streams; prefer raw bytes
      // so UTF-8 byte limits and fatal decoding match the streaming path.
      body = new Uint8Array(await response.arrayBuffer());
      if (body.byteLength > 8192) {
        throw new Error(
          response.ok
            ? 'Managed group authority exceeds its size limit'
            : 'Managed group authority is unavailable'
        );
      }
    } else {
      body = new TextEncoder().encode(await response.text());
      if (body.byteLength > 8192) {
        throw new Error(
          response.ok
            ? 'Managed group authority exceeds its size limit'
            : 'Managed group authority is unavailable'
        );
      }
    }
    if (body.byteLength === 0) {
      throw new Error('Managed group authority is unavailable');
    }
    if (!response.ok) {
      // Only the error body tells a terminal `UPGRADE_REQUIRED` and a
      // retryable `PROTOCOL_UNSUPPORTED` from an outage.
      let error: unknown;
      try {
        error = JSON.parse(utf8Decode(body, { fatal: true }));
      } catch {
        error = undefined;
      }
      throwIfUpgradeRequired(response.status, error);
      throwIfProtocolUnsupported(response.status, error);
      throw new Error('Managed group authority is unavailable');
    }
    return body;
  });
  return verifyGroupAuthority(
    JSON.parse(utf8Decode(buffer, { fatal: true })),
    {
      ...connection.certificateTrust,
      relayScopeId: connection.relayScopeId,
      nowMilliseconds: Date.now(),
    }
  );
}

/**
 * Managed group keys come from a signed response under the compiled
 * environment root. Each authority request carries the Relay protocol version
 * of this SDK.
 */
export async function resolveHostedGroupOptions(
  connection: HostedSignalProtocolRelayConnection,
  options: HostedGroupOptions
): Promise<GroupOptions> {
  if (
    Object.keys(options).some(
      (key) => !['profileKey', 'store', 'endorsementCache'].includes(key)
    )
  )
    throw new Error(
      'Hosted group configuration cannot override managed authority'
    );
  let current:
    { value: GroupAuthority; notBefore: number; notAfter: number } | undefined;
  let pending: Promise<GroupAuthority> | undefined;
  const resolveAuthority = async (): Promise<GroupAuthority> => {
    const now = Date.now();
    if (current && now >= current.notBefore && now < current.notAfter)
      return current.value;
    if (pending) return pending;
    pending = (async () => {
      const authority = await fetchAuthority(connection);
      const root = decodeGroupTrustRoot(authority.trustRoot);
      const value: GroupAuthority = {
        trustRoot: authority.trustRoot,
        authorityKeyId: authority.keyId,
        ...(options.endorsementCache === undefined
          ? {}
          : {
              endorsementManager: new EndorsementManager(
                options.endorsementCache,
                root.endorsementRootPublicKey
              ),
            }),
      };
      current = {
        value,
        notBefore: authority.notBeforeMilliseconds,
        notAfter: authority.notAfterMilliseconds,
      };
      return value;
    })();
    try {
      return await pending;
    } finally {
      pending = undefined;
    }
  };
  const authority = await resolveAuthority();
  return {
    ...authority,
    resolveAuthority,
    profileKey: options.profileKey,
    ...(options.store === undefined ? {} : { store: options.store }),
  };
}
