# Examples

Each directory is a small, complete app that uses the OpenE2EE Signal Protocol
SDK through `createHostedSignalProtocolClient()`. Each app connects to a
Sandbox environment of the OpenE2EE Signal Protocol Relay. `oe new` writes the
connection URL to `.env.local`.

| Example | Platform | Store | Key custody |
|---|---|---|---|
| [`node-signal-relay-quickstart`](node-signal-relay-quickstart/README.md) | Node.js 22.18 or later | `nodeStore()` | `same-origin` |
| [`browser-signal-relay-vite`](browser-signal-relay-vite/README.md) | Browser, with Vite | `indexedDbStore()` | `same-origin` |
| [`expo-signal-relay-chat`](expo-signal-relay-chat/README.md) | iOS and Android, with Expo | `expoStore()` | `os-keychain` |
| [`electron-safe-storage`](electron-safe-storage/README.md) | Electron main process | `nodeStore()` | `os-keychain` |

Each example pins an SDK version in its `package.json`. CI type-checks each
example against the package that npm publishes.

The examples use `hostedSignalProtocolRelaySandboxIdentity()`, which works
only in a Sandbox environment. For a Production environment, read
[Identity and authentication](https://docs.open-e2ee.dev/signal-relay/identity).
