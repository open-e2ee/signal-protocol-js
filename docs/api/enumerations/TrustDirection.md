[**@open-e2ee/signal-protocol-sdk**](../README.md)

***

[@open-e2ee/signal-protocol-sdk](../README.md) / TrustDirection

# Enumeration: TrustDirection

Which way a message flows, for trust verification context.

Trust verification behavior differs when you send a message and when you
receive one:

- SENDING: Stricter verification. Do not send to untrusted identities.
  Prevent accidentally leaking information to attackers.

- RECEIVING: More permissive. Allow receiving from changed identities
  but warn the user. Maintains communication while alerting to risks.

Receiving and sending can use different product policies. Sending to an
untrusted identity risks disclosure, while receiving can surface the change
without releasing new plaintext to that identity.

## Example

```typescript
// Before sending
const trusted = await isTrustedIdentity(
  address,
  theirIdentityKey,
  TrustDirection.SENDING
);
if (!trusted) {
  throw new UntrustedIdentityError(address, theirIdentityKey);
}

// When receiving
const trusted = await isTrustedIdentity(
  address,
  theirIdentityKey,
  TrustDirection.RECEIVING
);
if (!trusted) {
  // Log warning but allow decryption
  logger.warn('Receiving from untrusted identity', { address });
}
```

## Enumeration Members

### RECEIVING

> **RECEIVING**: `"receiving"`

The client receives the message from the remote party.

Use more permissive verification:
- Allow receiving from new identities (TOFU)
- Allow receiving from changed identities with warning
- Maintain communication while alerting user to risks

***

### SENDING

> **SENDING**: `"sending"`

The client sends the message to the remote party.

Use stricter verification:
- Require explicit user trust for new identities
- Block sending if the identity key changed without user confirmation
- Prevent information leakage to potential attackers
