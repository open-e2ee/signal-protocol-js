# Migrating to v16.0.0

> Navigation: [README](../README.md) | [Package Surface](./PACKAGE_SURFACE.md) |
> [CHANGELOG](../CHANGELOG.md) | [Security Model](./SECURITY.md)

`@open-e2ee/signal-protocol-sdk` `16.0.0` removes the APIs, subpaths, and legacy
compatibility paths deprecated in `15.5.0`, flips renamed error classes to their
canonical `error.name` strings, makes Device Transfer v2-only, drops the
redundant `redemptionTime` argument from `receiveProfileKeyCredential`, and
applies forward-only SQLite migration v9 to drop four unused legacy tables.

## Upgrade path and storage compatibility

- **Recommended upgrade sequence:** `15.3.1` -> `15.4.0` -> `15.5.0` -> `16.0.0`.
- **Direct `15.3.x -> 16.0.0` upgrades remain supported:** The migration runner
  retains its v1 readers for SQLite, IndexedDB, and KeyValue stores so devices
  jumping directly from `15.3.x` to `16.0.0` migrate cleanly.
- **SQLite migration v9 (forward-only rollback behavior):** SQLite migration v9
  drops four unused legacy tables (`profile_keys` and its index
  `idx_profile_keys_version`, `group_master_keys`, `group_state_cache`, and
  `auth_credential_cache`). Rolling back an already-migrated `16.0.0` SQLite
  database to `15.5.0` **fails closed** with a newer-schema error and **zero
  data loss** (the older SDK refuses to open `user_version = 9` without modifying
  or deleting any rows).

## Root entry point (`477 -> 213` exports)

The package root (`@open-e2ee/signal-protocol-sdk`) now exports only the 213
core portable APIs, namespaces (`keys`, `safety`, `encoding`), protocol
contracts, and core error types.

| Removed from root | Replacement in v16.0.0 |
| --- | --- |
| `createHostedSignalProtocolClient`, `resumeHostedSignalProtocolClient`, `HostedSignalProtocolRelay*`, `bindSignalProtocolRelayLifecycle`, `SignalProtocolRelayLifecycle*`, `SignalProtocolRelayProtocol*` | `@open-e2ee/signal-protocol-sdk/relay` (`createRelayClient`, `resumeRelayClient`, typed facets `client.devices`, `client.presence`, `client.members`, `client.push`, standalone helpers, `bindRelayLifecycle`, and canonical errors/types) |
| `DefaultSignalProtocolClient` | `createSignalProtocolClient()` from `@open-e2ee/signal-protocol-sdk` or `@open-e2ee/signal-protocol-sdk/client` (direct class construction is retired) |
| `media`, `MediaAttachment*`, `SignalProtocolClientMedia*`, `SignalProtocolClient*Attachment*`, `SignalProtocolClientSyncDeleteInput`, `MediaAttachmentDeleteSyncInput` | `@open-e2ee/signal-protocol-sdk/attachments` (`Attachment*`, `ClientAttachments`, `ClientAttachment*`) |
| `blocking`, `SignalProtocolBlocking*`, `BlockedRecipientEntry` | `@open-e2ee/signal-protocol-sdk/blocking` |
| `GROUP_ID_PREFIX`, `createGroupId`, `extractGroupId`, `isGroupId`, `GroupId`, `GROUP_TRUST_ROOT_VERSION`, `decodeGroupTrustRoot`, `encodeGroupTrustRoot`, `GroupTrustRoot`, `GroupAuthorization`, `GroupServer`, `GroupStateStore`, `GroupSnapshot`, `GroupMemberInput`, `PresentedGroupMemberInput`, `InvitedGroupMemberInput`, `DecryptedGroup`, `GroupReceiveRecord`, `GroupFetchState`, `GroupFetchDenial`, `GroupRecordSource`, `GroupUnverifiedOrigin` | `@open-e2ee/signal-protocol-sdk/groups` |
| `DeviceRecord`, `RetryRequest`, `SesameMessage`, `SesameStats`, `UserRecord`, `SenderKeyState` | `@open-e2ee/signal-protocol-sdk/types` |
| `KeyTransparencyVerificationError`, `KeyTransparencyFailureCode`, `SenderKeyDistributionMessage` | `@open-e2ee/signal-protocol-sdk/client` |
| `ServiceId` | `@open-e2ee/signal-protocol-sdk/zk/groups` |
| `CredentialPublicKey`, `VerificationFailure`, `ServerRootPublicKey`, `ServerDerivedPublicKey` | `@open-e2ee/signal-protocol-sdk/zk/credentials` |

## Removed subpaths (`61 -> 40` public subpaths / `42` exports)

All 21 deprecated subpaths are removed from `package.json#exports`. Every
non-dropped symbol is available on its kept parent subpath:

| Removed subpath | Replacement in v16.0.0 |
| --- | --- |
| `./client/compose` | `@open-e2ee/signal-protocol-sdk/client` |
| `./client/config` | `@open-e2ee/signal-protocol-sdk/client` |
| `./client/constants` | `@open-e2ee/signal-protocol-sdk/client` |
| `./client/endorsement-manager` | `@open-e2ee/signal-protocol-sdk/client` |
| `./client/headless` | `@open-e2ee/signal-protocol-sdk/client` |
| `./client/types` | `@open-e2ee/signal-protocol-sdk/client` |
| `./utils/retry` | `@open-e2ee/signal-protocol-sdk/client` (`withRetry`, `isRetryableError`, `SignalProtocolRetryConfig`) |
| `./device/constants` | `@open-e2ee/signal-protocol-sdk/device` |
| `./device/device-id` | `@open-e2ee/signal-protocol-sdk/device` |
| `./device/lifecycle` | `@open-e2ee/signal-protocol-sdk/device` |
| `./encoding/hex` | `@open-e2ee/signal-protocol-sdk/encoding` |
| `./files` | `@open-e2ee/signal-protocol-sdk/attachments` (`streamingEncrypt`, `streamingDecrypt`, `DEFAULT_SEGMENT_SIZE`, `secureZeroBytes`) |
| `./media` | `@open-e2ee/signal-protocol-sdk/attachments` (canonical `Attachment*` names) |
| `./keys/generation` | `@open-e2ee/signal-protocol-sdk/keys` |
| `./keys/types` | `@open-e2ee/signal-protocol-sdk/keys` |
| `./remote/signal-relay/types` | `@open-e2ee/signal-protocol-sdk/remote/signal-relay` |
| `./types/address` | `@open-e2ee/signal-protocol-sdk/types` |
| `./types/messages` | `@open-e2ee/signal-protocol-sdk/types` |
| `./types/utils` | `@open-e2ee/signal-protocol-sdk/types` or `@open-e2ee/signal-protocol-sdk/encoding` |
| `./username/link` | `@open-e2ee/signal-protocol-sdk/username` |
| `./server-clock` | Dropped (internal-only; see below) |

## Removed symbols with no public replacement

- **7 internal protocol types and constants (previously leaked on root):**
  `MAX_MESSAGE_KEYS`, `MAX_RECEIVER_CHAINS`, `MAX_SKIP`,
  `MLKEMBraidAgentState`, `MLKEMBraidMessage`, `ResolvedSPQRInfoStrings`, and
  `VersionNegotiationState`.
- **4 deprecated version helpers (previously on root and `versions.ts`):**
  `X3DH_SPEC`, `parseVersion`, `isCompatible`, and `formatVersion`. Use
  `PQXDH_SPEC` and the exported wire-format constants directly.
- **3 internal server-clock helpers (previously on `./server-clock`):**
  `recordServerClockSample`, `estimateServerTimestamp`, and `resetServerClock`.
  Clock skew tracking is internal to the SDK client transport.
- **5 deprecated symbols on `./types`:** `DEFAULT_TRUST_OPTIONS`,
  `validateProtocolStrategy`, `SessionExpiredError`,
  `SesameSessionNotFoundError`, and `SesameDecryptionError`. (`NetworkConstraints`
  is retained on `./types`.)

## Peer isolation and subpath cleanup

- **`./hooks` vs `./hooks/react-native`:** React Native hooks (`useKeyRotation`,
  `useKeyRotationWithControls`, `UseKeyRotationOptions`, `useRelayLifecycle`,
  `UseRelayLifecycleOptions`) are removed from `@open-e2ee/signal-protocol-sdk/hooks`
  and exported from `@open-e2ee/signal-protocol-sdk/hooks/react-native`.
  Platform-neutral React hooks (`useSingleFlight`, `useSessionHealth`,
  `useGroupMembership`, `useRelayConnectionState`) remain on `./hooks` without
  requiring `react-native`.
- **`./profile` vs `./profile/convex`:** Convex-backed profile operations
  (`rotateOwnProfileKey`, `verifyUnidentifiedAccessMode`,
  `updateEncryptedProfile`, `UpdateEncryptedProfileApi`,
  `UpdateEncryptedProfileParams`, `ProfileKeyApi`, `OwnEncryptedProfileSnapshot`,
  `OwnEncryptedProfileStateStore`, `ProfileKeyRotationStage`,
  `ProfileKeyRotationError`) are removed from
  `@open-e2ee/signal-protocol-sdk/profile` and exported from
  `@open-e2ee/signal-protocol-sdk/profile/convex`.
- **`./identity/server`:** Removed the deprecated `ManagedSignalRelayProfileName`
  alias (use `RelayIdentityProfileName`) and replaced
  `HostedSignalProtocolRelayHttpError` with `RelayHttpError`.
- **`./client`:** Removed `DefaultSignalProtocolClient`, legacy `Hosted*`
  exports, `bindSignalProtocolRelayLifecycle`, and
  `SignalProtocolRelayProtocolError`. Use `@open-e2ee/signal-protocol-sdk/relay`
  for OpenE2EE Signal Protocol Relay APIs and `createSignalProtocolClient()` for
  custom transports.

## Canonical `error.name` values

In `15.x`, renamed error classes retained their legacy `error.name` strings. In
`16.0.0`, every error reports its canonical class name:

| Legacy `15.x` `error.name` | Canonical `16.0.0` `error.name` |
| --- | --- |
| `HostedSignalProtocolRelayHttpError` | `RelayHttpError` |
| `HostedSignalProtocolRelayUpgradeRequiredError` | `UpgradeRequiredError` |
| `HostedSignalProtocolRelayDeviceRevokedError` | `DeviceRevokedError` |
| `HostedSignalProtocolRelayDeviceUnknownError` | `DeviceUnknownError` |
| `HostedSignalProtocolRelayDeviceLinkError` | `DeviceLinkError` |
| `HostedSignalProtocolRelayDeviceLinkRequiredError` | `DeviceLinkRequiredError` |
| `HostedSignalProtocolRelayDeviceProvisioningError` | `DeviceProvisioningError` |
| `HostedSignalProtocolRelayResumeError` | `RelayResumeError` |
| `HostedSignalProtocolRelayPresenceError` | `PresenceError` |
| `HostedSignalProtocolRelayAccountDeletionError` | `AccountDeletionError` |
| `SignalProtocolRelayProtocolError` | `RelayProtocolError` |
| `SendNeverAcceptedBySignalProtocolRelayError` | `RelaySendUnacceptedError` |
| `SignalProtocolRelayNameConflictError` | `RelayNameConflictError` |
| `MediaAttachmentError` | `AttachmentError` |

## Device Transfer v2-only

Device Transfer (`@open-e2ee/signal-protocol-sdk/device`) is now exclusively
Transfer Protocol v2 (`TRANSFER_PROTOCOL_VERSION = 2`). The `15.x`
`allowInsecureLegacyV1` opt-in, `TransferProtocolOptions`, and
`LEGACY_TRANSFER_PROTOCOL_VERSION` are removed. Legacy v1 QR payloads, key
derivation calls, unauthenticated transfer packets, and v1 backups are rejected
with an explicit upgrade-required error instructing the user to update the
sending device.

## `receiveProfileKeyCredential` signature

`receiveProfileKeyCredential` and `receiveBlindedProfileKeyCredential` drop the
redundant `redemptionTime` parameter and take four arguments:

<!-- doc-snippet:skip requires-external-context -->
```ts
receiveProfileKeyCredential(publicKey, response, requestContext, currentTime);
```

Verification always uses `response.redemptionTime` directly.
