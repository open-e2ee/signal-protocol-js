# Electron example with safeStorage

This example runs two identities, Alice and Bob, in the main process of an
Electron app. Alice sends one encrypted message to Bob through a Sandbox
environment of the OpenE2EE Signal Protocol Relay. Bob decrypts the message
and prints it. Then the app quits. The app opens no window.

Each identity keeps its state in a `nodeStore()` database in the `userData`
directory of the app. `ElectronSafeStorageSignalProtocolSecretVault` keeps the
database key of each store. It encrypts the key with Electron `safeStorage`,
and writes only the ciphertext to a file. Thus each identity keeps its Sandbox
account from one run to the next.

## Requirements

- An OpenE2EE account. `oe auth login` opens a browser to sign in.
- On Linux, a secret store such as GNOME libsecret or KWallet. The vault
  refuses the `basic_text` and `unknown` backends of `safeStorage`.

## Run the example

```bash
npx @open-e2ee/oe@latest auth login
npx @open-e2ee/oe@latest new
npm install
npm start
```

npm can warn that `better-sqlite3-multiple-ciphers` has an install script that
is not approved. The package includes prebuilt Node-API binaries, so the
example does not need the script.

`npm start` compiles `src/main.ts` to `dist/main.js`, then starts Electron.

`oe new` creates a Relay project and its Sandbox environment. It writes the
Sandbox connection URL to `OPEN_E2EE_SIGNAL_RELAY_URL` in `.env.local`. It also
writes `open-e2ee.config.ts` and adds `@open-e2ee/oe` to `devDependencies`. If
the project exists, run `oe link PROJECT_SLUG` in place of `oe new`. The app
reads `.env.local` with `process.loadEnvFile()`.

The connection URL is public configuration. It is not a credential.
`.gitignore` keeps `.env.local` out of Git.

The app prints the account ID of Alice and of Bob, and the protection of the
store. Then it prints `Bob received from <Alice's account ID>: Hello from
Alice`.

## Key storage

`safeStorage` encrypts with a key that the operating system holds: the macOS
Keychain, Windows DPAPI, or the Linux secret store. The vault declares the
custody `os-keychain`, so the store reports `keyCustody: 'os-keychain'`.

Use the vault only in the main process, after `app.whenReady()`. The directory
of the vault file must exist before the first write. On macOS, sign each build
with the same identity. A build with a different signature can make the
Keychain ask the user again.

To start again with new accounts, delete the `signal-protocol` directory in
the `userData` directory of the app. Each new identity uses one of the test
accounts of the Sandbox environment. The
[Sandbox boundary](https://docs.open-e2ee.dev/signal-relay#sandbox-boundary)
gives the number.

## Production

`hostedSignalProtocolRelaySandboxIdentity()` works only in a Sandbox
environment. A Production environment needs an explicit identity mode. Read
[Identity and authentication](https://docs.open-e2ee.dev/signal-relay/identity).
