# Run the Signal Protocol SDK examples

<!-- Reviewed 2026-12-23 -->

Start with the [local Node quickstart](../examples/node-signal-relay-quickstart/README.md).
After the install, `npm run local` works offline without an account.
Alice and Bob keep their session when you restart the program.

## Try hosted delivery

Use the [Node.js app](#nodejs) to send through the OpenE2EE Signal Protocol Relay from a terminal.
Use [Vite](#browser-with-vite) to compare browser stores, [Expo](#expo) for chat on two devices, or [Electron](#electron) for desktop key storage.

These hosted examples use
`hostedSignalProtocolRelaySandboxIdentity()`, which works only in a Sandbox
environment. Use test data only.

## Set up one app

You need an OpenE2EE account. Use Node.js 22.18 or later for these commands.
Check the platform requirements below before you install dependencies.

1. Clone the public repository.

   ```bash
   git clone https://github.com/open-e2ee/signal-protocol-js.git
   cd signal-protocol-js
   ```

2. Change to the directory for your platform.

   | Platform | Command |
   | --- | --- |
   | Node.js | `cd examples/node-signal-relay-quickstart` |
   | Browser | `cd examples/browser-signal-relay-vite` |
   | Expo | `cd examples/expo-signal-relay-chat` |
   | Electron | `cd examples/electron-safe-storage` |

3. Sign in.

   ```bash
   npx @open-e2ee/oe@latest auth login
   ```

4. Create a Relay project. For an existing project, replace `new` with `link PROJECT_SLUG`.

   ```bash
   npx @open-e2ee/oe@latest new
   ```

5. Install the dependencies.

   ```bash
   npm install
   ```

The CLI writes the Sandbox connection URL to `.env.local` in the app directory.
Each app pins the SDK in its own `package.json`. Run the command for your platform in that directory.

The snippets show how to open one client in each app. The linked source files
also show message delivery and client lifecycle. Use the same store for the
client and the Sandbox identity.

## Node.js

Use Node.js 22.18 or later. Run `npm start`. The terminal prints both account IDs
and `Bob received from <Alice's account ID>: Hello from Alice`.
Run the app again to check that both IDs stay the same.

[main.ts](https://github.com/open-e2ee/signal-protocol-js/blob/main/examples/node-signal-relay-quickstart/src/main.ts)
opens a separate database for each account. The example
[file vault](https://github.com/open-e2ee/signal-protocol-js/blob/main/examples/node-signal-relay-quickstart/src/file-vault.ts)
keeps the key on the same disk as the database. The example disables content recovery.

<!-- doc-snippet:skip requires-node-example-and-sandbox -->
```ts
import { createHostedSignalProtocolClient, hostedSignalProtocolRelaySandboxIdentity } from '@open-e2ee/signal-protocol-sdk';
import { nodeStore } from '@open-e2ee/signal-protocol-sdk/local/store/node';
import { fileVault } from './file-vault.ts';

const relayUrl = process.env.OPEN_E2EE_SIGNAL_RELAY_URL;
if (!relayUrl) throw new Error('Set the Sandbox URL in .env.local');

const storage = await nodeStore({
  directory: '.data/alice',
  vault: fileVault('.data/alice-vault.json'),
});
const client = await createHostedSignalProtocolClient({
  adapters: { storage },
  protocol: { contentRecovery: { mode: 'off' } },
  hosted: {
    relayUrl,
    getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(storage),
  },
});
```

## Browser with Vite

Run `npm run dev`. Open the local URL that Vite prints.
Select **Send a message from Alice to Bob**. The page shows the decrypted message.

In [main.ts](https://github.com/open-e2ee/signal-protocol-js/blob/main/examples/browser-signal-relay-vite/src/main.ts),
Alice keeps her account in IndexedDB. Scripts on the same origin can read the records and their key.
Bob uses `inMemoryStore()`. Each reload creates a new Sandbox test account for Bob.

<!-- doc-snippet:skip requires-vite-and-sandbox -->
```ts
import { createHostedSignalProtocolClient, hostedSignalProtocolRelaySandboxIdentity } from '@open-e2ee/signal-protocol-sdk';
import { indexedDbStore } from '@open-e2ee/signal-protocol-sdk/local/store/web';

const storage = await indexedDbStore();
const alice = await createHostedSignalProtocolClient({
  adapters: { storage },
  hosted: {
    relayUrl: import.meta.env.VITE_OPEN_E2EE_SIGNAL_RELAY_URL,
    getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(storage),
  },
});
```

## Expo

Use a native build with SQLCipher. Expo Go lacks SQLCipher.
Run `npx expo run:ios` with Xcode or `npx expo run:android` with Android Studio.
Install the app on two devices or simulators in the same Sandbox environment.

1. Copy the account ID from the first device.
2. Enter that ID and a message on the second device.
3. Tap **Send**. The first device shows the sender’s account ID and the decrypted message.

[index.ts](https://github.com/open-e2ee/signal-protocol-js/blob/main/examples/expo-signal-relay-chat/index.ts)
loads `react-native-get-random-values` before the SDK.
[App.tsx](https://github.com/open-e2ee/signal-protocol-js/blob/main/examples/expo-signal-relay-chat/App.tsx)
opens the store inside an async function. Expo SecureStore holds the database key.

<!-- doc-snippet:skip requires-native-expo-and-sandbox -->
```ts
import { createHostedSignalProtocolClient, hostedSignalProtocolRelaySandboxIdentity } from '@open-e2ee/signal-protocol-sdk';
import { expoStore } from '@open-e2ee/signal-protocol-sdk/local/store/expo';
import { ExpoSecureStoreSignalProtocolSecretVault } from '@open-e2ee/signal-protocol-sdk/local/vault/expo-secure-store';

async function openClient() {
  const relayUrl = process.env.EXPO_PUBLIC_OPEN_E2EE_SIGNAL_RELAY_URL;
  if (!relayUrl) throw new Error('Set the Sandbox URL in .env.local');
  const storage = await expoStore({ vault: new ExpoSecureStoreSignalProtocolSecretVault() });
  const client = await createHostedSignalProtocolClient({
    adapters: { storage },
    hosted: {
      relayUrl,
      getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(storage),
    },
  });
  return { client, storage };
}
```

## Electron

On Linux, configure a secret store such as GNOME libsecret or KWallet.
Run `npm start`. The main process prints the decrypted message and exits without a window.

[main.ts](https://github.com/open-e2ee/signal-protocol-js/blob/main/examples/electron-safe-storage/src/main.ts)
loads `.env.local` and waits for Electron before it opens the stores.
For each account, the vault uses `safeStorage` to encrypt the database key before it writes the key to disk.

<!-- doc-snippet:skip requires-electron-and-sandbox -->
```ts
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { app, safeStorage } from 'electron';
import { createHostedSignalProtocolClient, hostedSignalProtocolRelaySandboxIdentity } from '@open-e2ee/signal-protocol-sdk';
import { nodeStore } from '@open-e2ee/signal-protocol-sdk/local/store/node';
import { ElectronSafeStorageSignalProtocolSecretVault } from '@open-e2ee/signal-protocol-sdk/local/vault/electron-safe-storage';

process.loadEnvFile(join(app.getAppPath(), '.env.local'));
const relayUrl = process.env.OPEN_E2EE_SIGNAL_RELAY_URL;
if (!relayUrl) throw new Error('Set the Sandbox URL in .env.local');
await app.whenReady();
const directory = join(app.getPath('userData'), 'signal-protocol', 'alice');
await mkdir(directory, { recursive: true });
const vault = new ElectronSafeStorageSignalProtocolSecretVault({
  safeStorage,
  file: join(directory, 'vault.json'),
});
const storage = await nodeStore({ directory: join(directory, 'store'), vault });
const client = await createHostedSignalProtocolClient({
  adapters: { storage },
  hosted: {
    relayUrl,
    getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(storage),
  },
});
```

## Move to Production

Choose the [identity mode](https://docs.open-e2ee.dev/signal-relay/identity) for your Production environment.
For device-owned identity, use `hostedSignalProtocolRelayDeviceOwnedIdentity(storage)`.
For application-bound identity, supply the signed-in user’s assertion through `getIdentityAssertion`.

For a custom-token ES256 profile, follow the [Node setup instructions](https://github.com/open-e2ee/signal-protocol-js/tree/main/examples/node-signal-relay-quickstart#production-and-member-identity).
Run `npm run member-identity` in that directory.
[member-identity.ts](https://github.com/open-e2ee/signal-protocol-js/blob/main/examples/node-signal-relay-quickstart/src/member-identity.ts)
shows how to resolve members and verify a signed member statement. Keep the signing key on your backend.
