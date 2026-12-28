[**@open-e2ee/signal-protocol-sdk**](../../../README.md)

***

[@open-e2ee/signal-protocol-sdk](../../../README.md) / [keys](../README.md) / generateRegistrationId

# Function: generateRegistrationId()

> **generateRegistrationId**(): `Promise`\<`number`\>

Generate random registration ID

Range: 1 to 16383, the largest value that survives the 14-bit `0x3FFF` mask
the multi-recipient sealed sender format applies to registration IDs. A
generated 16384 would mask to 0 on the wire, so the range excludes it.

Uses CSPRNG (generateRandomBytes) instead of Math.random() for
cryptographic security.

## Returns

`Promise`\<`number`\>
