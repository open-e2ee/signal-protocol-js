[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / HostedSignalProtocolRelayWakeOptions

# ~~Interface: HostedSignalProtocolRelayWakeOptions~~

## Deprecated

Import canonical Relay types from `@open-e2ee/signal-protocol-sdk/relay`.
Removed from root in v16.0.0.

## Properties

### ~~client~~

> `readonly` **client**: [`HostedSignalProtocolRelayWakeClient`](HostedSignalProtocolRelayWakeClient.md)

***

### ~~deadlineMs?~~

> `readonly` `optional` **deadlineMs?**: `number`

The time in milliseconds that the stored receives may take after the
acknowledgment. The pass stops between records at the deadline, and
the next pass continues. No limit by default.
