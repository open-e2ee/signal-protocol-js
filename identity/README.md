# Member Identity (`@open-e2ee/signal-protocol-sdk/identity/server`)

Stateless server-side helpers for OpenE2EE Signal Protocol Relay member
identity, paired with the client-side `hostedSignalProtocolRelayMemberIdentity(client)`
handle exported from the package root.

## Server-side helpers

Import from `@open-e2ee/signal-protocol-sdk/identity/server`:

- `issueIdentityAssertion()` — sign short-lived ES256 custom-token assertions
  (`token_use: "identity"`) for registration, refresh, and recovery.
- `resolveMembers()` — resolve 1 to 100 application subjects to bound Relay
  account addresses directly from a custom-token backend
  (`POST /signal/v1/backend/members/resolve`). Accepts `relayUrl`, `profile` +
  `publishableKey`, or `origin` + `publishableKey`. Throws
  `HostedSignalProtocolRelayHttpError` on non-OK HTTP responses.
- `verifyMemberStatement()` / `verifyAndBind()` — verify short-lived
  Relay-signed Ed25519 own-account member statements offline against pinned
  trust roots (`relayUrl`, `profile`, or explicit `trustRoots`). Throws
  `MemberStatementVerificationError` with a typed `.reason` code on failure.

<!-- doc-snippet:skip requires-external-context -->
```ts
import {
  issueIdentityAssertion,
  resolveMembers,
  verifyAndBind,
} from '@open-e2ee/signal-protocol-sdk/identity/server';

const assertion = await issueIdentityAssertion({
  privateKey: identitySigningPrivateKey,
  kid: 'auth-key-2026',
  issuer: 'https://auth.example.com',
  audience: 'chat-prod',
  subject: session.userId,
  purpose: request.purpose,
  assurance: request.assurance,
});

const members = await resolveMembers({
  relayUrl: process.env.OPEN_E2EE_SIGNAL_RELAY_URL!,
  privateKey: identitySigningPrivateKey,
  kid: 'auth-key-2026',
  issuer: 'https://auth.example.com',
  audience: 'chat-prod',
  subjects: ['user_alice', 'user_bob'],
});

await verifyAndBind(
  statementFromDevice,
  {
    relayUrl: process.env.OPEN_E2EE_SIGNAL_RELAY_URL!,
    signalRelayScopeId,
    expectedSubject: session.userId,
  },
  async ({ member, accountAddress }) => {
    await db.saveSignalBinding(member.subject, accountAddress);
  },
);
```

## Client-side handle

Import `hostedSignalProtocolRelayMemberIdentity` from `@open-e2ee/signal-protocol-sdk`:

<!-- doc-snippet:skip requires-external-context -->
```ts
import { hostedSignalProtocolRelayMemberIdentity } from '@open-e2ee/signal-protocol-sdk';

const members = hostedSignalProtocolRelayMemberIdentity(client);
const me = await members.currentMember();
const peer = await members.findMember('user_bob');
const statement = await members.memberStatement({ getIdentityAssertion });
```

See the runnable [Node member-identity walkthrough](../examples/node-signal-relay-quickstart/src/member-identity.ts)
and the [Identity documentation](https://docs.open-e2ee.dev/signal-relay/identity).
