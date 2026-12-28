/**
 * Typed client facets for `@open-e2ee/signal-protocol-sdk/relay`.
 */

import type { DefaultSignalProtocolClient } from '../client';
import {
  approveHostedSignalProtocolRelayDeviceLink,
  listHostedSignalProtocolRelayDevices,
  removeHostedSignalProtocolRelayDevice,
  renameHostedSignalProtocolRelayDevice,
  type HostedSignalProtocolRelayDeviceLinkApprovalOptions,
  type HostedSignalProtocolRelayOwnDevice,
} from './provisioning/hosted-device-management';
import {
  sendHostedSignalProtocolRelayFirstSync,
  type HostedSignalProtocolRelayFirstSyncBundle,
  type HostedSignalProtocolRelayFirstSyncOptions,
} from './provisioning/hosted-device-first-sync';
import {
  hostedSignalProtocolRelayPresence,
  type HostedSignalProtocolRelayPresence,
} from './presence/hosted-presence';
import {
  hostedSignalProtocolRelayMemberIdentity,
  type HostedSignalProtocolRelayMemberIdentity,
} from './hosted-member-identity';
import {
  registerHostedSignalProtocolRelayPush,
  removeHostedSignalProtocolRelayPush,
  type HostedSignalProtocolRelayPushRegistration,
} from './hosted-push';

/** Typed device-management facet attached to `RelayClient.devices`. */
export interface DevicesFacet {
  list(): Promise<readonly HostedSignalProtocolRelayOwnDevice[]>;
  rename(deviceId: number, name: string): Promise<void>;
  remove(deviceId: number): Promise<void>;
  approveLink(
    linkCode: string,
    options?: HostedSignalProtocolRelayDeviceLinkApprovalOptions,
  ): Promise<{ readonly deviceId: number }>;
  sendFirstSync(
    deviceId: number,
    bundle: HostedSignalProtocolRelayFirstSyncBundle,
    options?: HostedSignalProtocolRelayFirstSyncOptions,
  ): Promise<{ readonly bundleId: string }>;
}

/** Typed push-notification facet attached to `RelayClient.push`. */
export interface PushFacet {
  register(registration: HostedSignalProtocolRelayPushRegistration): Promise<void>;
  remove(): Promise<void>;
}

/** Signal Protocol client bound to the OpenE2EE Signal Protocol Relay with typed facets. */
export interface RelayClient extends DefaultSignalProtocolClient {
  readonly devices: DevicesFacet;
  readonly presence: HostedSignalProtocolRelayPresence;
  readonly members: HostedSignalProtocolRelayMemberIdentity;
  readonly push: PushFacet;
}

const ATTACHED_FACETS = new WeakSet<DefaultSignalProtocolClient>();

/** Attach typed `devices`, `presence`, `members`, and `push` facets onto a client instance. */
export function attachSignalProtocolRelayFacets(
  client: DefaultSignalProtocolClient,
): RelayClient {
  if (ATTACHED_FACETS.has(client)) {
    return client as unknown as RelayClient;
  }

  const devices: DevicesFacet = Object.freeze({
    list: () => listHostedSignalProtocolRelayDevices(client),
    rename: (deviceId: number, name: string) =>
      renameHostedSignalProtocolRelayDevice(client, deviceId, name),
    remove: (deviceId: number) =>
      removeHostedSignalProtocolRelayDevice(client, deviceId),
    approveLink: (
      linkCode: string,
      options?: HostedSignalProtocolRelayDeviceLinkApprovalOptions,
    ) => approveHostedSignalProtocolRelayDeviceLink(client, linkCode, options),
    sendFirstSync: (
      deviceId: number,
      bundle: HostedSignalProtocolRelayFirstSyncBundle,
      options?: HostedSignalProtocolRelayFirstSyncOptions,
    ) => sendHostedSignalProtocolRelayFirstSync(client, deviceId, bundle, options),
  });

  const push: PushFacet = Object.freeze({
    register: (registration: HostedSignalProtocolRelayPushRegistration) =>
      registerHostedSignalProtocolRelayPush({ client, registration }),
    remove: () => removeHostedSignalProtocolRelayPush({ client }),
  });

  Object.defineProperties(client, {
    devices: {
      value: devices,
      enumerable: true,
      configurable: false,
      writable: false,
    },
    presence: {
      get: () => hostedSignalProtocolRelayPresence(client),
      enumerable: true,
      configurable: false,
    },
    members: {
      get: () => hostedSignalProtocolRelayMemberIdentity(client),
      enumerable: true,
      configurable: false,
    },
    push: {
      value: push,
      enumerable: true,
      configurable: false,
      writable: false,
    },
  });

  ATTACHED_FACETS.add(client);
  return client as unknown as RelayClient;
}
