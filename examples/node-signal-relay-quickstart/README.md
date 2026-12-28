# Node quickstart

<!-- Reviewed 2026-12-28 -->

Run Alice and Bob in one process with the OpenE2EE Signal Protocol SDK.
This example pins the maintained TypeScript package
`@open-e2ee/signal-protocol-sdk`. The commands and imports here use its
Node store and session APIs. Its wire format does not interoperate with
Signal Messenger or libsignal.

## Exchange a message locally

Use Node.js 22.18 or later on macOS or Linux. In a checkout of
[the SDK](https://github.com/open-e2ee/signal-protocol-js), open
`examples/node-signal-relay-quickstart`. Only the install needs network
access. You do not need an OpenE2EE account, the `oe` CLI or an environment file.

```bash
npm ci --ignore-scripts
npm run local
```

Compare the lines `Alice sent` and `Bob decrypted`. Both should show the
same message ID. Alice also decrypts Bob's reply. Run `npm run local` again.
Look for `Continued the saved session.` and a new message ID.

[src/local.ts](src/local.ts) passes the encrypted message directly to Bob.
To start a session, Bob generates a signed prekey and two one-time prekeys.
Alice gets only the public bundle. Both identities run here, so the
example knows that the bundle belongs to Bob. In an app, let users
verify each other's identities. Bob consumes both one-time prekeys on
the first decryption. Later messages update the saved session. A session
with no reply expires after 30 days.

**Use test messages only.** Each `nodeStore()` keeps its identity keys,
prekeys and session state in a separate encrypted database under
`.data/local/`. Its database key lives beside it in a JSON file. Anyone
who can read the directory can read the keys. Keep the directory private
and run one copy at a time.

The identities and database keys last across runs. This local demo has
no background key rotation. If setup stops halfway or a file is missing,
stop the example. Put back the exact missing files or remove only
`.data/local/` to discard both test identities. The next run starts over.
Do not roll a live session back to an older copy. Removing these files
does not erase backups or delete any hosted accounts.

## Try hosted delivery

Use the OpenE2EE Signal Protocol Relay when the devices run separately or
one is offline. This version still runs both devices here, but routes the
message through a Sandbox environment. It uses separate accounts and
stores. Sign in with an OpenE2EE account in the browser that `oe` opens.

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
writes `open-e2ee.config.ts` and adds `@open-e2ee/oe` to `devDependencies`.
Run `npm install` after that change to update the lockfile, even if you
already installed the local example. For an existing project, replace
`oe new` with `oe link PROJECT_SLUG`.

The connection URL is public configuration. Keep private keys out of it.
`.gitignore` keeps `.env.local` and `.data/` out of Git.

The program prints the account ID of Alice and of Bob, and the protection of
the store. Then it prints `Bob received from <Alice's account ID>: Hello from
Alice`.

The relay never needs message plaintext or device private keys.
It is not blind. It sees the outside of the envelope, and the outside of an
envelope is real information. For this send, the Relay handles public
prekeys, ciphertext, routing identifiers, message size and timing.

The hosted client refills low supplies of one-time prekeys at startup.
In a long-running app, call `await client.rotatePreKeys()` periodically.
Each call refills low supplies and refreshes signed prekeys that have
expired or reached the refresh interval, two days by default. This
example exits after the exchange and schedules no checks.

When one-time keys run out, a new session can use a signed last-resort
KEM prekey. A linked device shares the account identity but gets its own
registration ID, prekeys and sessions. It cannot decrypt traffic sent
before it was linked.

## Key storage and recovery

`src/file-vault.ts` keeps the database key of each store in a JSON file below
`.data/`. The vault declares no custody, so the store reports the key custody
`same-origin`: the key is on the same disk as the database. For a different
custody level, pass a vault that declares `os-keychain` or `app-vault`. The
[Electron example](../electron-safe-storage/README.md) uses the safeStorage vault, which
declares `os-keychain`.

Both examples set `protocol.contentRecovery.mode` to `off`. This limits what
remains on disk, but the SDK cannot recover message content for a resend.
With a separate OS keychain or application vault you can choose to retain
content for retries. Consider who can access that vault before you do.

Choose a history policy separately. These are application designs, not
SDK presets.

| Application | What to protect | Tradeoff |
| --- | --- | --- |
| Business archive | Store encrypted history and give authorized devices a way to recover it without giving the server the keys. | Losing control of a recovery key can expose archived messages. |
| Higher-risk messaging | Keep little history and disable content recovery. | Losing a device can mean losing messages. |
| Collaboration | Let current members recover selected history for offline work. Recheck membership before sharing keys. | Removing a member cannot recall copies already on a device. |

Keep the hosted stores between runs. Each new identity uses one
of the Sandbox test accounts. The
[Sandbox boundary](https://docs.open-e2ee.dev/signal-relay#sandbox-boundary)
gives the number.

## Production and member identity

`sandboxIdentity()` from `@open-e2ee/signal-protocol-sdk/relay` works only in a
Sandbox environment. A Production environment needs an explicit identity mode.
Read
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
resolves subjects from the server with `resolveMembers()`, optionally calls
`findMember()`, requests a signed `memberStatement()`, and verifies the
statement offline with `verifyMemberStatement()`.
