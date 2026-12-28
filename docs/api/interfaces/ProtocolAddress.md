[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / ProtocolAddress

# Interface: ProtocolAddress

Represents a unique device address in the Signal Protocol.

Format: userId:deviceId (e.g., "user123:1")

This follows the Signal Protocol convention where SignalProtocolAddress.toString()
returns "name:deviceId". See: https://signal.org/docs/

## Example

```typescript
const address = ProtocolAddress.create('user123', 1);
console.log(ProtocolAddress.toString(address)); // "user123:1"

const parsed = ProtocolAddress.parse('user456:2');
console.log(parsed.userId);   // "user456"
console.log(parsed.deviceId); // 2
```

## Properties

### deviceId

> `readonly` **deviceId**: `number`

Device identifier (unique per user, typically 1 for primary device)

***

### userId

> `readonly` **userId**: `string`

User identifier (UUID, username, or application-specific ID)
