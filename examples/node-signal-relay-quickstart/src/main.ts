import { join } from 'node:path';
import {
  createHostedSignalProtocolClient,
  hostedSignalProtocolRelaySandboxIdentity,
} from '@open-e2ee/signal-protocol-sdk';
import { nodeStore } from '@open-e2ee/signal-protocol-sdk/local/store/node';
import { fileVault } from './file-vault.ts';

// The Sandbox connection URL that `oe new` writes to .env.local.
const relayUrl = process.env.OPEN_E2EE_SIGNAL_RELAY_URL ?? '';
if (!relayUrl) {
  throw new Error('Set OPEN_E2EE_SIGNAL_RELAY_URL in .env.local. Run `oe new` in this directory to write it.');
}

// Each identity keeps its store in .data, so it keeps its Sandbox account
// from one run to the next.
const dataDirectory = join(import.meta.dirname, '..', '.data');

async function openIdentity(name: string) {
  const storage = await nodeStore({
    directory: join(dataDirectory, name),
    vault: fileVault(join(dataDirectory, `${name}-vault.json`)),
  });
  try {
    const client = await createHostedSignalProtocolClient({
      adapters: { storage },
      // The file vault keeps the database key on the same disk as the database,
      // so this example keeps no message content for a resend. Remove this
      // line when the vault is an OS keychain or an application vault.
      protocol: { contentRecovery: { mode: 'off' } },
      // Sandbox only. A Production environment needs an explicit identity mode.
      hosted: { relayUrl, getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(storage) },
    });
    return { storage, client };
  } catch (error) {
    await storage.close();
    throw error;
  }
}

const alice = await openIdentity('alice');
const bob = await openIdentity('bob');
console.log(`Alice: ${alice.client.userId}`);
console.log(`Bob: ${bob.client.userId}`);
console.log('Store protection:', alice.storage.protection);

const delivered = new Promise<void>((resolve) => {
  bob.client.registerHook('onMessageDecrypted', async (message) => {
    console.log(`Bob received from ${message.senderId}: ${message.content}`);
    resolve();
  });
});

let timer: ReturnType<typeof setTimeout> | undefined;
try {
  await alice.client.send(bob.client.userId, 'Hello from Alice');
  bob.client.startRelaySubscription();
  await Promise.race([
    delivered,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('No message arrived within 30 seconds.')), 30_000);
    }),
  ]);
} finally {
  clearTimeout(timer);
  await Promise.all([alice.client.stop(), bob.client.stop()]);
  await Promise.all([alice.storage.close(), bob.storage.close()]);
}
