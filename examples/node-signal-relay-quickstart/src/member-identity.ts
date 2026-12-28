import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  createHostedSignalProtocolClient,
  hostedSignalProtocolRelayMemberIdentity,
} from '@open-e2ee/signal-protocol-sdk';
import {
  issueIdentityAssertion,
  resolveMembers,
  verifyMemberStatement,
} from '@open-e2ee/signal-protocol-sdk/identity/server';
import { nodeStore } from '@open-e2ee/signal-protocol-sdk/local/store/node';
import { fileVault } from './file-vault.ts';

// Custom-token member-identity walkthrough for an environment configured with
// an ES256 profile key. Set these values in .env.local before running:
// - OPEN_E2EE_SIGNAL_RELAY_URL
// - IDENTITY_ISSUER, IDENTITY_AUDIENCE, IDENTITY_KID, IDENTITY_PRIVATE_JWK_PATH
// Optional: IDENTITY_OPEN_LOOKUP=1 when open member lookup is enabled.
const signalRelayUrl = process.env.OPEN_E2EE_SIGNAL_RELAY_URL ?? '';
const issuer = process.env.IDENTITY_ISSUER ?? '';
const audience = process.env.IDENTITY_AUDIENCE ?? '';
const kid = process.env.IDENTITY_KID ?? '';
const privateJwkPath = process.env.IDENTITY_PRIVATE_JWK_PATH ?? '';
const openLookupEnabled = process.env.IDENTITY_OPEN_LOOKUP === '1';

if (!signalRelayUrl || !issuer || !audience || !kid || !privateJwkPath) {
  throw new Error(
    'Set OPEN_E2EE_SIGNAL_RELAY_URL, IDENTITY_ISSUER, IDENTITY_AUDIENCE, IDENTITY_KID, and IDENTITY_PRIVATE_JWK_PATH in .env.local.',
  );
}

const parsedSignalProtocolRelayUrl = new URL(signalRelayUrl);
const publishableKey = parsedSignalProtocolRelayUrl.pathname.split('/').filter(Boolean).at(-1) ?? '';
if (!publishableKey) {
  throw new Error('OPEN_E2EE_SIGNAL_RELAY_URL must end with the environment publishable key.');
}

const privateKey = JSON.parse(await readFile(privateJwkPath, 'utf8')) as JsonWebKey;
const dataDirectory = join(import.meta.dirname, '..', '.data', 'member-identity');

async function connectMember(subject: string) {
  const storage = await nodeStore({
    directory: join(dataDirectory, subject),
    vault: fileVault(join(dataDirectory, `${subject}-vault.json`)),
  });
  try {
    const client = await createHostedSignalProtocolClient({
      adapters: { storage },
      protocol: { contentRecovery: { mode: 'off' } },
      hosted: {
        relayUrl: signalRelayUrl,
        getIdentityAssertion: (request) =>
          issueIdentityAssertion({
            privateKey,
            kid,
            issuer,
            audience,
            subject,
            purpose: request.purpose,
            assurance: request.assurance,
          }),
      },
    });
    return { storage, client };
  } catch (error) {
    await storage.close();
    throw error;
  }
}

const alice = await connectMember('user_alice');
const bob = await connectMember('user_bob');

try {
  const aliceMembers = hostedSignalProtocolRelayMemberIdentity(alice.client);
  console.log('Relay scope ID:', aliceMembers.signalRelayScopeId);
  console.log('Alice currentMember():', await aliceMembers.currentMember());

  // 1. Backend member resolution (works even when open lookup is disabled).
  const backendResults = await resolveMembers({
    origin: parsedSignalProtocolRelayUrl.origin,
    publishableKey,
    privateKey,
    kid,
    issuer,
    audience,
    subjects: ['user_alice', 'user_bob', 'user_unregistered'],
  });
  console.log('Backend resolveMembers():', backendResults);

  // 2. Client-side open lookup (requires open member lookup enabled in Console).
  if (openLookupEnabled) {
    const bobLookup = await aliceMembers.findMember('user_bob');
    console.log('Client findMember(user_bob):', bobLookup);
  }

  // 3. On-demand signed own-account statement + offline server verification.
  const statement = await aliceMembers.memberStatement({
    getIdentityAssertion: () =>
      issueIdentityAssertion({
        privateKey,
        kid,
        issuer,
        audience,
        subject: 'user_alice',
        purpose: 'refresh',
      }),
  });
  const profile = signalRelayUrl.includes('sandbox.') ? 'sandbox' : 'prod';
  const verified = await verifyMemberStatement(statement, {
    profile,
    signalRelayScopeId: aliceMembers.signalRelayScopeId,
    expectedSubject: 'user_alice',
  });
  console.log('Offline verified statement:', {
    accountAddress: verified.accountAddress,
    member: verified.member,
    notAfterMilliseconds: verified.notAfterMilliseconds,
  });
} finally {
  await Promise.all([alice.client.stop(), bob.client.stop()]);
  await Promise.all([alice.storage.close(), bob.storage.close()]);
}
