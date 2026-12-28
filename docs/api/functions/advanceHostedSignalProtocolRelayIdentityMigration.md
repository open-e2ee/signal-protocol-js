[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / advanceHostedSignalProtocolRelayIdentityMigration

# ~~Function: advanceHostedSignalProtocolRelayIdentityMigration()~~

> **advanceHostedSignalProtocolRelayIdentityMigration**(`options`): `Promise`\<[`HostedSignalProtocolRelayIdentityMigrationSnapshot`](../interfaces/HostedSignalProtocolRelayIdentityMigrationSnapshot.md)\>

Advance one hosted provider-migration transition without accepting an account ID.

The application supplies provider assertions through the same purpose-aware
callback used by hosted bootstrap. The transport owns device-token storage
and the HTTP representation.

OpenE2EE Signal Protocol Relay currently exposes no customer-invoked identity
migration on in-use environments, and this helper does not convert a
device-owned Sandbox environment to custom-token or native-provider identity.
To change an in-use Sandbox identity source, reset Sandbox or create a new
Relay project and select the target identity profile before the first device
registers.

## Parameters

### options

[`HostedSignalProtocolRelayIdentityMigrationOptions`](../interfaces/HostedSignalProtocolRelayIdentityMigrationOptions.md)

## Returns

`Promise`\<[`HostedSignalProtocolRelayIdentityMigrationSnapshot`](../interfaces/HostedSignalProtocolRelayIdentityMigrationSnapshot.md)\>
