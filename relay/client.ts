/**
 * Canonical Design A client factories for `@open-e2ee/signal-protocol-sdk/relay`.
 */

import type { SignalProtocolRemoteObjectStore } from '../remote/object-store';
import type {
  SignalProtocolLocalSecretVault,
  SignalProtocolLocalStore,
  SignalProtocolManager,
} from '../types';
import {
  createHostedSignalProtocolClient,
  linkHostedSignalProtocolRelayDevice,
  type HostedSignalProtocolClientOptions,
  type HostedSignalProtocolRelayManagedDeviceLinkOptions,
} from '../client/signal-relay/bootstrap';
import {
  resumeHostedSignalProtocolClient,
  type HostedSignalProtocolResumeOptions,
} from '../client/signal-relay/hosted-resume';
import {
  joinHostedSignalProtocolRelayAccount,
  type HostedSignalProtocolRelayJoinOptions,
  type HostedSignalProtocolRelayJoinResult,
} from '../client/signal-relay/provisioning/hosted-device-join';
import { attachSignalProtocolRelayFacets, type RelayClient } from './facets';

/**
 * Options for `createRelayClient`.
 *
 * Uses top-level optional adapter fields (`storage`, `vault`, `remoteObjectStore`,
 * `device`, `logger`, `hooks`) alongside `relay: { url, ... }`.
 */
export interface RelayClientOptions extends Omit<
  HostedSignalProtocolClientOptions,
  'adapters' | 'hosted'
> {
  /** Required local protocol store for the current runtime. */
  readonly storage: SignalProtocolLocalStore;
  /** Optional local secret vault for application-supplied secret storage. */
  readonly vault?: SignalProtocolLocalSecretVault;
  /** Optional remote object store override for encrypted attachments. */
  readonly remoteObjectStore?: SignalProtocolRemoteObjectStore;
  /** Optional device metadata overrides. */
  readonly device?: { readonly name?: string };
  /**
   * Internal test seam. Not a supported application option.
   *
   * @hidden
   */
  readonly protocolManager?: SignalProtocolManager;
  /** OpenE2EE Signal Protocol Relay connection and identity options. */
  readonly relay: Omit<HostedSignalProtocolClientOptions['hosted'], 'relayUrl'> & {
    /** Public environment-scoped Signal Protocol Relay connection URL. */
    readonly url: string;
  };
}

/**
 * Options for `resumeRelayClient`.
 *
 * Resumes an existing scoped session without assertion or registration fallback.
 */
export interface RelayResumeOptions extends Omit<
  HostedSignalProtocolResumeOptions,
  'adapters' | 'hosted'
> {
  /** Required local protocol store for the current runtime. */
  readonly storage: SignalProtocolLocalStore;
  /** Optional local secret vault for application-supplied secret storage. */
  readonly vault?: SignalProtocolLocalSecretVault;
  /** Optional remote object store override for encrypted attachments. */
  readonly remoteObjectStore?: SignalProtocolRemoteObjectStore;
  /** Optional device metadata overrides. */
  readonly device?: { readonly name?: string };
  /** @hidden */
  readonly protocolManager?: never;
  /** OpenE2EE Signal Protocol Relay connection and resume options. */
  readonly relay: Omit<HostedSignalProtocolResumeOptions['hosted'], 'relayUrl'> & {
    /** Public environment-scoped Signal Protocol Relay connection URL. */
    readonly url: string;
  };
}

/** Result of joining an existing OpenE2EE Signal Protocol Relay account on a new device. */
export interface JoinAccountResult extends Omit<HostedSignalProtocolRelayJoinResult, 'client'> {
  /** The started client of the new device with typed facets attached. */
  readonly client: RelayClient;
}

/** Create and start an OpenE2EE Signal Protocol Relay client with typed facets. */
export async function createRelayClient(
  options: RelayClientOptions,
): Promise<RelayClient> {
  const {
    storage,
    vault: _vault,
    remoteObjectStore: _remoteObjectStore,
    device: _device,
    protocolManager,
    relay,
    ...clientOptions
  } = options;
  const { url, ...hostedRest } = relay;
  const client = await createHostedSignalProtocolClient({
    ...clientOptions,
    adapters: {
      storage,
      ...(protocolManager !== undefined ? { protocolManager } : {}),
    },
    hosted: {
      ...hostedRest,
      relayUrl: url,
    },
  });
  return attachSignalProtocolRelayFacets(client);
}

/** Resume an existing OpenE2EE Signal Protocol Relay client with typed facets. */
export async function resumeRelayClient(
  options: RelayResumeOptions,
): Promise<RelayClient> {
  const {
    storage,
    vault: _vault,
    remoteObjectStore: _remoteObjectStore,
    device: _device,
    protocolManager,
    relay,
    ...clientOptions
  } = options;
  const { url, ...hostedRest } = relay;
  const client = await resumeHostedSignalProtocolClient({
    ...clientOptions,
    adapters: {
      storage,
      ...(protocolManager !== undefined ? { protocolManager } : {}),
    },
    hosted: {
      ...hostedRest,
      relayUrl: url,
    },
  });
  return attachSignalProtocolRelayFacets(client);
}

/** Join an existing OpenE2EE Signal Protocol Relay account as a linked device. */
export async function joinAccount(
  options: HostedSignalProtocolRelayJoinOptions,
): Promise<JoinAccountResult> {
  const result = await joinHostedSignalProtocolRelayAccount(options);
  return {
    ...result,
    client: attachSignalProtocolRelayFacets(result.client),
  };
}

/** Link a new device directly from an active device store on the OpenE2EE Signal Protocol Relay. */
export async function linkDevice(
  options: HostedSignalProtocolRelayManagedDeviceLinkOptions,
): Promise<RelayClient> {
  const client = await linkHostedSignalProtocolRelayDevice(options);
  return attachSignalProtocolRelayFacets(client);
}
