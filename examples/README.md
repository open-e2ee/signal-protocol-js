# Examples

## Signal Protocol Relay quickstarts

Each app below uses `createHostedSignalProtocolClient()` against an OpenE2EE
Signal Protocol Relay Sandbox environment (`oe new` writes the connection URL
to `.env.local`).

| Example | Platform | Store | Key custody |
|---|---|---|---|
| [`node-signal-relay-quickstart`](node-signal-relay-quickstart/README.md) | Node.js 22.18 or later (includes `member-identity.ts`) | `nodeStore()` | `same-origin` |
| [`browser-signal-relay-vite`](browser-signal-relay-vite/README.md) | Browser, with Vite | `indexedDbStore()` | `same-origin` |
| [`expo-signal-relay-chat`](expo-signal-relay-chat/README.md) | iOS and Android, with Expo | `expoStore()` | `os-keychain` |
| [`electron-safe-storage`](electron-safe-storage/README.md) | Electron main process | `nodeStore()` | `os-keychain` |

Each Relay quickstart pins a published SDK version in its `package.json`, and
CI type-checks it against the package on npm.

The default quickstarts use `hostedSignalProtocolRelaySandboxIdentity()`, which
works only in Sandbox. For application-bound Production environments (custom
tokens, Clerk, or Firebase), see
[Identity and authentication](https://docs.open-e2ee.dev/signal-relay/identity),
[`identity/README.md`](../identity/README.md), and
[`node-signal-relay-quickstart/src/member-identity.ts`](node-signal-relay-quickstart/src/member-identity.ts).
