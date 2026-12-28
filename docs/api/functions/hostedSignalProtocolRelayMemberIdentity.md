[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / hostedSignalProtocolRelayMemberIdentity

# ~~Function: hostedSignalProtocolRelayMemberIdentity()~~

> **hostedSignalProtocolRelayMemberIdentity**(`client`): [`HostedSignalProtocolRelayMemberIdentity`](../interfaces/HostedSignalProtocolRelayMemberIdentity.md)

Returns the hosted Signal Protocol Relay member identity handle bound to a
client created by `createHostedSignalProtocolClient`,
`resumeHostedSignalProtocolClient`, or `joinHostedSignalProtocolRelayAccount`.

## Parameters

### client

[`DefaultSignalProtocolClient`](../classes/DefaultSignalProtocolClient.md)

## Returns

[`HostedSignalProtocolRelayMemberIdentity`](../interfaces/HostedSignalProtocolRelayMemberIdentity.md)

## Example

```ts
const members = hostedSignalProtocolRelayMemberIdentity(client);
const peer = await members.findMember('user_bob');
if (peer.state === 'bound') {
  await client.send(peer.accountAddress, 'Hello');
}
```
