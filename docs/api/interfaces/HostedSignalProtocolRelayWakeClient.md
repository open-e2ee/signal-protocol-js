[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / HostedSignalProtocolRelayWakeClient

# ~~Interface: HostedSignalProtocolRelayWakeClient~~

## Deprecated

Import canonical Relay types from `@open-e2ee/signal-protocol-sdk/relay`.
Removed from root in v16.0.0.

## Methods

### ~~processPendingReceives()~~

> **processPendingReceives**(`options?`): `Promise`\<\{ `processed`: `number`; `remaining`: `number`; \}\>

#### Parameters

##### options?

###### deadlineMs?

`number`

#### Returns

`Promise`\<\{ `processed`: `number`; `remaining`: `number`; \}\>

***

### ~~receiveIncomingEnvelopes()~~

> **receiveIncomingEnvelopes**(`envelopes`): `Promise`\<\{ `failedMessageIds`: `string`[]; `processedMessageIds`: `string`[]; \}\>

#### Parameters

##### envelopes

[`IncomingEnvelope`](IncomingEnvelope.md)[]

#### Returns

`Promise`\<\{ `failedMessageIds`: `string`[]; `processedMessageIds`: `string`[]; \}\>
