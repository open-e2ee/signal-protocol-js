import {
  createHostedSignalProtocolClient,
  hostedSignalProtocolRelaySandboxIdentity,
} from '@open-e2ee/signal-protocol-sdk';
import { inMemoryStore } from '@open-e2ee/signal-protocol-sdk/local/store/memory';
import { indexedDbStore } from '@open-e2ee/signal-protocol-sdk/local/store/web';

// The Sandbox connection URL that `oe new` writes to .env.local.
const relayUrl = String(import.meta.env.VITE_OPEN_E2EE_SIGNAL_RELAY_URL ?? '');

const button = document.querySelector<HTMLButtonElement>('#send')!;
const output = document.querySelector<HTMLPreElement>('#output')!;

function log(line: string): void {
  output.textContent += `${line}\n`;
  console.log(line);
}

async function start(): Promise<void> {
  if (!relayUrl) {
    throw new Error('Set VITE_OPEN_E2EE_SIGNAL_RELAY_URL in .env.local. Run `oe new` in this directory to write it.');
  }

  // Alice keeps her state in IndexedDB, so she keeps her Sandbox account
  // across page loads. One origin holds one IndexedDB identity.
  const aliceStorage = await indexedDbStore();
  const alice = await createHostedSignalProtocolClient({
    adapters: { storage: aliceStorage },
    // Sandbox only. A Production environment needs an explicit identity mode.
    hosted: { relayUrl, getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(aliceStorage) },
  });

  // Bob keeps his state in memory, so each page load creates a new Sandbox
  // account for Bob.
  const bobStorage = inMemoryStore();
  const bob = await createHostedSignalProtocolClient({
    adapters: { storage: bobStorage },
    hosted: { relayUrl, getIdentityAssertion: hostedSignalProtocolRelaySandboxIdentity(bobStorage) },
  });

  log(`Alice: ${alice.userId}`);
  log(`Bob: ${bob.userId}`);

  bob.registerHook('onMessageDecrypted', async (message) => {
    log(`Bob received from ${message.senderId}: ${message.content}`);
  });
  bob.startRelaySubscription();

  button.addEventListener('click', async () => {
    button.disabled = true;
    try {
      const result = await alice.send(bob.userId, 'Hello from Alice');
      log(`Alice sent message ${result.messageId}`);
    } catch (error) {
      log(`Send failed: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      button.disabled = false;
    }
  });
  button.disabled = false;
}

start().catch((error: unknown) => {
  log(`Start failed: ${error instanceof Error ? error.message : String(error)}`);
});
