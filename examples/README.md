# Examples

<!-- Reviewed 2026-12-28 -->

Start with the [local Node quickstart](node-signal-relay-quickstart/README.md).
Run `npm ci --ignore-scripts` and `npm run local` in that directory. Alice
and Bob exchange encrypted messages in one process, without an account.
Run it again to see the same two stores resume the session.

## Signal Protocol Relay quickstarts

To deliver messages between devices, each app below offers a Relay example
using `createRelayClient()` from `@open-e2ee/signal-protocol-sdk/relay` with an
OpenE2EE Signal Protocol Relay Sandbox environment (`oe new` writes the
connection URL to `.env.local`).

| Example | Platform | Store | Key custody |
|---|---|---|---|
| [`node-signal-relay-quickstart`](node-signal-relay-quickstart/README.md) | Node.js 22.18 or later (includes `member-identity.ts`) | `nodeStore()` | `same-origin` |
| [`browser-signal-relay-vite`](browser-signal-relay-vite/README.md) | Browser, with Vite | `indexedDbStore()` | `same-origin` |
| [`expo-signal-relay-chat`](expo-signal-relay-chat/README.md) | iOS and Android, with Expo | `expoStore()` | `os-keychain` |
| [`electron-safe-storage`](electron-safe-storage/README.md) | Electron main process | `nodeStore()` | `os-keychain` |

Each quickstart pins a published SDK version in its `package.json`.
CI also checks the examples against the next SDK package before release.

The default quickstarts use `sandboxIdentity()` from
`@open-e2ee/signal-protocol-sdk/relay`, which works only in Sandbox. For
application-bound Production environments (custom tokens, Clerk, or Firebase),
see
[Identity and authentication](https://docs.open-e2ee.dev/signal-relay/identity),
[`identity/README.md`](../identity/README.md), and
[`node-signal-relay-quickstart/src/member-identity.ts`](node-signal-relay-quickstart/src/member-identity.ts).
