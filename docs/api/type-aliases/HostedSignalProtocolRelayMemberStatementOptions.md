[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / HostedSignalProtocolRelayMemberStatementOptions

# Type Alias: HostedSignalProtocolRelayMemberStatementOptions

> **HostedSignalProtocolRelayMemberStatementOptions** = \{ `assertion`: `string`; `getIdentityAssertion?`: `never`; \} \| \{ `assertion?`: `never`; `getIdentityAssertion`: [`GetIdentityAssertion`](GetIdentityAssertion.md); \} & `object`

Input options for requesting an own-account member identity statement (`PROVE`).

## Type Declaration

### forceRefresh?

> `readonly` `optional` **forceRefresh?**: `boolean`

Bypass the in-process cache and request a newly signed statement from the Relay.
