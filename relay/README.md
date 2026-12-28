# OpenE2EE Signal Protocol Relay Client

`@open-e2ee/signal-protocol-sdk/relay` provides the canonical client entry point,
typed client facets (`devices`, `presence`, `members`, `push`), standalone
helpers, lifecycle binding, types, and errors for applications running against
the OpenE2EE Signal Protocol Relay.

## Usage

<!-- doc-snippet:illustrative canonical relay client creation -->
```typescript
import { createRelayClient } from '@open-e2ee/signal-protocol-sdk/relay';
import { inMemoryStore } from '@open-e2ee/signal-protocol-sdk/local/store/memory';

const client = await createRelayClient({
  storage: inMemoryStore(),
  relay: {
    url: relayUrl,
    getIdentityAssertion,
  },
});

const devices = await client.devices.list();
```
