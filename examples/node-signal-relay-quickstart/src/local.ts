import { randomUUID } from 'node:crypto';
import { lstat, mkdir, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { createSignalProtocolClient, type PreKeyBundle } from '@open-e2ee/signal-protocol-sdk';
import {
  createCompositeIdentityV1,
  generateEcOneTimePreKeys,
  generateEcSignedPreKey,
  generateKemOneTimePreKeys,
} from '@open-e2ee/signal-protocol-sdk/keys';
import { nodeStore } from '@open-e2ee/signal-protocol-sdk/local/store/node';
import { fileVault } from './file-vault.ts';

// Alice and Bob run in this one process, with no relay and no network. Each
// identity keeps its own store, apart from the stores of the hosted example.
const parent = join(import.meta.dirname, '..', '.data');
const dataDirectory = join(parent, 'local');
const database = 'open-e2ee-signal-protocol.db';
const vaultPath = (name: string) => join(dataDirectory, `${name}-vault.json`);
const resetAdvice = 'Restore the original files or remove only .data/local to start over with new test identities.';

// A partial copy must never cause a new identity to replace a saved one.
// Inspect both sides before opening either database.
async function prepareDemo() {
  for (const directory of [parent, dataDirectory]) {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const info = await lstat(directory);
    if (!info.isDirectory() || info.mode & (directory === parent ? 0o022 : 0o077)) {
      throw new Error('Use a private, local directory for the example.');
    }
  }
  if ((await readdir(dataDirectory)).length === 0) return true;
  for (const name of ['alice', 'bob']) {
    const directory = join(dataDirectory, name);
    for (const file of [directory, join(directory, database), vaultPath(name)]) {
      const info = await lstat(file).catch(() => null);
      const valid = file === directory ? info?.isDirectory() : info?.isFile() && info.size > 0;
      if (!info || !valid || info.mode & 0o077) {
        throw new Error(`Missing or unsafe demo files. ${resetAdvice}`);
      }
    }
  }
  return false;
}

async function openIdentity(name: string, firstRun: boolean) {
  const storage = await nodeStore({
    directory: join(dataDirectory, name),
    name: database,
    vault: fileVault(vaultPath(name)),
  });
  try {
    if (!firstRun && !(await storage.getIdentityKey())) {
      throw new Error(`A saved identity is missing. ${resetAdvice}`);
    }
    const client = await createSignalProtocolClient({
      identity: { userId: name },
      adapters: { storage },
      // The file vault keeps the database key on the same disk as the database,
      // so this example keeps no message content for a resend.
      protocol: { contentRecovery: { mode: 'off' } },
    });
    return {
      storage,
      client,
      async close() {
        try {
          await client.stop();
        } finally {
          await storage.close();
        }
      },
    };
  } catch (error) {
    await storage.close();
    throw error;
  }
}

type Identity = Awaited<ReturnType<typeof openIdentity>>;

/**
 * Make the public prekey bundle that another device needs to start a session.
 * With a relay, the SDK publishes the public keys and fetches the bundle.
 * The private keys stay on the device.
 */
async function createPreKeyBundle({ client, storage }: Identity): Promise<PreKeyBundle> {
  const identity = await storage.getIdentityKey();
  if (!identity) throw new Error('Bob needs a saved identity.');

  // This demo has exactly one sender and starts one session. Supply one
  // pair of one-time prekeys. The SDK consumes them on Bob's first decrypt.
  const signed = await generateEcSignedPreKey(identity);
  const [ec] = await generateEcOneTimePreKeys(1);
  const [kem] = await generateKemOneTimePreKeys(identity, 1);
  await storage.storeEcSignedPreKey(signed);
  await storage.storeEcOneTimePreKeys([ec]);
  await storage.storeKemOneTimePreKeys([kem]);
  return {
    registrationId: identity.registrationId,
    deviceId: client.address().deviceId,
    identity: createCompositeIdentityV1(identity),
    ecSignedPreKey: {
      keyId: signed.keyId,
      publicKey: signed.publicKey,
      signature: signed.signature,
    },
    ecOneTimePreKey: { keyId: ec.keyId, publicKey: ec.publicKey },
    kemOneTimePreKey: {
      keyId: kem.keyId,
      publicKey: kem.publicKey,
      signature: kem.signature,
    },
  };
}

async function sendMessage(alice: Identity, bob: Identity) {
  const aliceAddress = alice.client.address();
  const bobAddress = bob.client.address();

  // The first run starts the session. Later runs continue it from the stores.
  if (await alice.client.hasSession(bobAddress)) {
    console.log('Continued the saved session.');
  } else {
    await alice.client.establishSession(bobAddress, await createPreKeyBundle(bob));
    console.log('Started a new session.');
  }

  const sent = `Hello Bob, this is message ${randomUUID()}`;
  const encrypted = await alice.client.encryptMessage(bobAddress, sent);
  const received = await bob.client.decryptMessage(aliceAddress, encrypted);
  if (received !== sent) throw new Error('Bob did not decrypt the message that Alice sent.');

  // A session without a reply expires after 30 days.
  const answer = await bob.client.encryptMessage(aliceAddress, 'Received');
  const reply = await alice.client.decryptMessage(bobAddress, answer);
  if (reply !== 'Received') throw new Error('Alice did not receive Bob’s answer.');

  console.log(`Alice sent      ${sent}`);
  console.log(`Bob decrypted   ${received}`);
  console.log('Alice decrypted Bob’s reply.');
}

console.warn(
  'Use test messages only. The example keeps database keys beside the databases in .data/local.\n' +
    'Anyone who can read that directory can read the keys.\n'
);

// Only the current user can read the files that this process creates.
process.umask(0o077);
const firstRun = await prepareDemo();

const alice = await openIdentity('alice', firstRun);
try {
  const bob = await openIdentity('bob', firstRun);
  try {
    await sendMessage(alice, bob);
  } finally {
    await bob.close();
  }
} finally {
  await alice.close();
}
