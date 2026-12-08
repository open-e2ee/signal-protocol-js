import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { app, safeStorage } from 'electron';
import {
  createHostedSignalProtocolClient,
  hostedSignalProtocolRelaySandboxIdentity,
} from '@open-e2ee/signal-protocol-sdk';
import { nodeStore } from '@open-e2ee/signal-protocol-sdk/local/store/node';
import { ElectronSafeStorageSignalProtocolSecretVault } from '@open-e2ee/signal-protocol-sdk/local/vault/electron-safe-storage';

// The Sandbox connection URL that `oe new` writes to .env.local.
try {
  process.loadEnvFile(join(app.getAppPath(), '.env.local'));
} catch {
  // No .env.local. The variable can also come from the shell.
}
const relayUrl = process.env.OPEN_E2EE_SIGNAL_RELAY_URL ?? '';

async function openIdentity(name: string) {
  // Each identity keeps its store and its vault file in the app's userData
  // directory. The vault directory must exist before the vault writes to it.
  const directory = join(app.getPath('userData'), 'signal-protocol', name);
  await mkdir(directory, { recursive: true });
  const vault = new ElectronSafeStorageSignalProtocolSecretVault({
    safeStorage,
    file: join(directory, 'vault.json'),
  });
  const storage = await nodeStore({ directory: join(directory, 'store'), vault });
  try {
    const client = await createHostedSignalProtocolClient({
      adapters: { storage },
      // Sandbox only. A Production environment needs an explicit identity mode.
      hosted: { relayUrl, getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(storage) },
    });
    return { storage, client };
  } catch (error) {
    await storage.close();
    throw error;
  }
}

async function run(): Promise<void> {
  if (!relayUrl) {
    throw new Error('Set OPEN_E2EE_SIGNAL_RELAY_URL in .env.local. Run `oe new` in this directory to write it.');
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
}

// safeStorage is available only after the app is ready. This example opens
// no window: it runs the exchange in the main process, then quits.
app
  .whenReady()
  .then(run)
  .then(
    () => app.exit(0),
    (error: unknown) => {
      console.error(error);
      app.exit(1);
    },
  );
