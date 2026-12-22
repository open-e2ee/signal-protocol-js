[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / HostedSignalProtocolRelayMemberIdentity

# Interface: HostedSignalProtocolRelayMemberIdentity

Hosted Signal Protocol Relay member identity operations for one client.

## Properties

### signalRelayScopeId

> `readonly` **signalRelayScopeId**: `string`

Canonical base64url Signal Protocol Relay environment scope ID for the
connected hosted client. Pass this value as `signalRelayScopeId` to
`verifyMemberStatement` or `verifyAndBind`.

## Methods

### currentMember()

> **currentMember**(): `Promise`\<[`MemberIdentityEcho`](MemberIdentityEcho.md) \| `null`\>

Returns the locally stored Relay-verified member identity echo from
registration, recovery, device-link transfer, or a previous statement,
or `null` when unavailable (for example in device-owned environments).

#### Returns

`Promise`\<[`MemberIdentityEcho`](MemberIdentityEcho.md) \| `null`\>

***

### findMember()

> **findMember**(`subject`): `Promise`\<[`MemberResolveResult`](../type-aliases/MemberResolveResult.md)\>

Resolves a single application member subject to a Relay account address
using the project environment's opt-in open member lookup.

#### Parameters

##### subject

`string`

#### Returns

`Promise`\<[`MemberResolveResult`](../type-aliases/MemberResolveResult.md)\>

***

### findMembers()

> **findMembers**(`subjects`): `Promise`\<readonly [`MemberResolveResult`](../type-aliases/MemberResolveResult.md)[]\>

Resolves 1 to 25 application member subjects to Relay account addresses
using the project environment's opt-in open member lookup (`POST /signal/v1/identity/members/resolve`).

#### Parameters

##### subjects

readonly `string`[]

#### Returns

`Promise`\<readonly [`MemberResolveResult`](../type-aliases/MemberResolveResult.md)[]\>

***

### memberStatement()

> **memberStatement**(`options`): `Promise`\<[`HostedSignalProtocolRelayMemberStatement`](HostedSignalProtocolRelayMemberStatement.md)\>

Requests (or returns from in-process single-flight cache) a short-lived,
Relay-signed own-account member identity statement (`POST /signal/v1/identity/statement`).

#### Parameters

##### options

[`HostedSignalProtocolRelayMemberStatementOptions`](../type-aliases/HostedSignalProtocolRelayMemberStatementOptions.md)

#### Returns

`Promise`\<[`HostedSignalProtocolRelayMemberStatement`](HostedSignalProtocolRelayMemberStatement.md)\>
