# Node quickstart

This example runs two identities, Alice and Bob, in one Node.js process. Alice
sends one encrypted message to Bob through a Sandbox environment of the
OpenE2EE Signal Protocol Relay. Bob decrypts the message and prints it.

Each identity keeps its state in a `nodeStore()` database below `.data/`. Thus
each identity keeps its Sandbox account from one run to the next.

## Requirements

- Node.js 22.18 or later. Node.js runs `src/main.ts` without a build step.
- An OpenE2EE account. `oe auth login` opens a browser to sign in.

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

`oe new` creates a Relay project and its Sandbox environment. It writes the
Sandbox connection URL to `OPEN_E2EE_SIGNAL_RELAY_URL` in `.env.local`. It also
writes `open-e2ee.config.ts` and adds `@open-e2ee/oe` to `devDependencies`. If
the project exists, run `oe link PROJECT_SLUG` in place of `oe new`.

The connection URL is public configuration. It is not a credential.
`.gitignore` keeps `.env.local` and `.data/` out of Git.

The program prints the account ID of Alice and of Bob, and the protection of
the store. Then it prints `Bob received from <Alice's account ID>: Hello from
Alice`.

## Key storage

`src/file-vault.ts` keeps the database key of each store in a JSON file below
`.data/`. The vault declares no custody, so the store reports the key custody
`same-origin`: the key is on the same disk as the database. For a different
custody level, pass a vault that declares `os-keychain` or `app-vault`. The
[Electron example](../electron-safe-storage/README.md) uses the safeStorage vault, which
declares `os-keychain`.

Because the key is on the same disk, `src/main.ts` sets
`protocol.contentRecovery.mode` to `off`: the SDK keeps no message content for
a resend. Without that line, the SDK makes the same decision and logs
`Content recovery is off` as an error on each start. Remove the line when the
vault declares `os-keychain` or `app-vault`.

To start again with new accounts, delete `.data/`. Each new identity uses one
of the test accounts of the Sandbox environment. The
[Sandbox boundary](https://docs.open-e2ee.dev/signal-relay#sandbox-boundary)
gives the number.

## Production and member identity

`hostedSignalProtocolRelaySandboxIdentity()` works only in a Sandbox
environment. A Production environment needs an explicit identity mode. Read
[Identity and authentication](https://docs.open-e2ee.dev/signal-relay/identity).

For an environment configured with a custom-token ES256 profile, run the
member-identity walkthrough in `src/member-identity.ts`:

```bash
npm run member-identity
```

Set `OPEN_E2EE_SIGNAL_RELAY_URL`, `IDENTITY_ISSUER`, `IDENTITY_AUDIENCE`,
`IDENTITY_KID`, and `IDENTITY_PRIVATE_JWK_PATH` in `.env.local` (and optional
`IDENTITY_OPEN_LOOKUP=1` when open member lookup is enabled on the
environment). The script registers two members, calls `currentMember()`,
resolves subjects from the backend with `resolveMembers()`, optionally calls
`findMember()`, requests a signed `memberStatement()`, and verifies the
statement offline with `verifyMemberStatement()`.
