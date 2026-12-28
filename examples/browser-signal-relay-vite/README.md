# Browser example with Vite

This example runs two identities, Alice and Bob, in one browser page. When you
click the button, Alice sends one encrypted message to Bob through a Sandbox
environment of the OpenE2EE Signal Protocol Relay. Bob decrypts the message,
and the page shows it.

Alice keeps her state in IndexedDB with `indexedDbStore()`, so she keeps her
Sandbox account across page loads. Bob keeps his state in memory with
`inMemoryStore()`, so each page load creates a new Sandbox account for Bob.

## Requirements

- Node.js 20.19, or 22.12 or later, for Vite.
- An OpenE2EE account. `oe auth login` opens a browser to sign in.

## Run the example

```bash
npx @open-e2ee/oe@latest auth login
npx @open-e2ee/oe@latest new
npm install
npm run dev
```

Then open the URL that Vite prints, and click the button.

`oe new` creates a Relay project and its Sandbox environment. It writes the
Sandbox connection URL to `VITE_OPEN_E2EE_SIGNAL_RELAY_URL` in `.env.local`,
because this package depends on `vite`. It also writes `open-e2ee.config.ts`
and adds `@open-e2ee/oe` to `devDependencies`. If the project exists, run
`oe link PROJECT_SLUG` in place of `oe new`.

The connection URL is public configuration. It is not a credential. Vite puts
the value in the page bundle. `.gitignore` keeps `.env.local` out of Git.

## Key storage

`indexedDbStore()` encrypts each value with a key that the same IndexedDB
database holds. The store reports `atRest: 'record-cipher'` and
`keyCustody: 'same-origin'`. A script that runs in the origin of the page can
read the key. The store prints a console warning about this when it creates
the key. Set a Content Security Policy to decrease the risk of cross-site
scripting.

The database name is fixed, so one origin holds one `indexedDbStore()`
identity. To start again with a new account for Alice, delete the site data of
the page in the browser.

Each new identity uses one of the test accounts of the Sandbox environment.
The [Sandbox boundary](https://docs.open-e2ee.dev/signal-relay#sandbox-boundary)
gives the number.

## Production

`sandboxIdentity()` from `@open-e2ee/signal-protocol-sdk/relay` works only in a
Sandbox environment. A Production environment needs an explicit identity mode.
Read
[Identity and authentication](https://docs.open-e2ee.dev/signal-relay/identity)
and the [browser guide](https://docs.open-e2ee.dev/start/browser).
