# Utilities (`15.x` compatibility)

`utils/retry.ts` is retained through `15.x` as the backing module for the
`@open-e2ee/signal-protocol-sdk/utils/retry` subpath. Internal concurrency and
transfer helpers live with their domain owners (`internal/concurrency/` and
`profile/avatar-transfer.ts`).

## Retry usage

<!-- doc-snippet:skip requires-external-context -->
```ts
import {
  isRetryableError,
  withRetry,
} from "@open-e2ee/signal-protocol-sdk/utils/retry";

const bundle = await withRetry(
  () => relay.fetchPreKeyBundle(userId, deviceId),
  {
    operationName: "fetch prekey bundle",
    maxRetries: 2,
  },
);
```

`withRetry()` uses bounded exponential backoff with optional jitter. It does not
retry known protocol and identity failures. It does retry transient network,
timeout, database-lock, and concurrency failures.

Retry only a read-only or idempotent operation. The caller
must not wrap an arbitrary mutation without an idempotency contract.

See the [error-handling guide](../docs/ERROR_HANDLING.md) and
[API reference](../docs/api/README.md).
