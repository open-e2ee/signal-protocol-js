import { useEffect, useRef, useState } from 'react';
import { Button, FlatList, SafeAreaView, StyleSheet, Text, TextInput, View } from 'react-native';
import {
  createHostedSignalProtocolClient,
  hostedSignalProtocolRelaySandboxIdentity,
} from '@open-e2ee/signal-protocol-sdk';
import { expoStore } from '@open-e2ee/signal-protocol-sdk/local/store/expo';
import { ExpoSecureStoreSignalProtocolSecretVault } from '@open-e2ee/signal-protocol-sdk/local/vault/expo-secure-store';

// The Sandbox connection URL that `oe new` writes to .env.local. Expo puts
// the value in the bundle when it builds the app.
const relayUrl = process.env.EXPO_PUBLIC_OPEN_E2EE_SIGNAL_RELAY_URL ?? '';

type Client = Awaited<ReturnType<typeof createHostedSignalProtocolClient>>;
type Received = { id: string; senderId: string; content: string };

async function openClient() {
  if (!relayUrl) {
    throw new Error('Set EXPO_PUBLIC_OPEN_E2EE_SIGNAL_RELAY_URL in .env.local. Run `oe new` in this directory to write it.');
  }
  // SQLCipher keeps the database encrypted. The database key is in the
  // iOS Keychain or the Android Keystore, through Expo SecureStore.
  const storage = await expoStore({ vault: new ExpoSecureStoreSignalProtocolSecretVault() });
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

export default function App() {
  const [client, setClient] = useState<Client>();
  const [status, setStatus] = useState('Starting');
  const [peerId, setPeerId] = useState('');
  const [text, setText] = useState('');
  const [received, setReceived] = useState<Received[]>([]);
  const nextId = useRef(0);

  useEffect(() => {
    let stopped = false;
    let opened: Awaited<ReturnType<typeof openClient>> | undefined;
    openClient()
      .then((value) => {
        opened = value;
        if (stopped) return;
        value.client.registerHook('onMessageDecrypted', async (message) => {
          const entry = { id: String(nextId.current++), senderId: message.senderId, content: String(message.content) };
          setReceived((list) => [entry, ...list]);
        });
        value.client.startRelaySubscription();
        setClient(value.client);
        setStatus('Ready');
      })
      .catch((error: unknown) => setStatus(`Start failed: ${error instanceof Error ? error.message : String(error)}`))
      .finally(() => {
        if (stopped && opened) void opened.client.stop().then(() => opened?.storage.close());
      });
    return () => {
      stopped = true;
      if (opened) void opened.client.stop().then(() => opened?.storage.close());
    };
  }, []);

  async function send() {
    if (!client || !peerId.trim() || !text) return;
    try {
      await client.send(peerId.trim(), text);
      setText('');
      setStatus('Sent');
    } catch (error) {
      setStatus(`Send failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  return (
    <SafeAreaView style={styles.screen}>
      <Text style={styles.label}>Your account ID</Text>
      <Text selectable style={styles.value}>{client?.userId ?? '…'}</Text>
      <Text style={styles.label}>Status</Text>
      <Text style={styles.value}>{status}</Text>
      <TextInput
        style={styles.input}
        placeholder="Account ID of the other device"
        autoCapitalize="none"
        autoCorrect={false}
        value={peerId}
        onChangeText={setPeerId}
      />
      <TextInput style={styles.input} placeholder="Message" value={text} onChangeText={setText} />
      <Button title="Send" disabled={!client} onPress={send} />
      <FlatList
        data={received}
        keyExtractor={(item) => item.id}
        renderItem={({ item }) => (
          <View style={styles.message}>
            <Text style={styles.label}>{item.senderId}</Text>
            <Text>{item.content}</Text>
          </View>
        )}
      />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1, gap: 8, padding: 16 },
  label: { fontSize: 12, opacity: 0.6 },
  value: { fontSize: 14 },
  input: { borderWidth: 1, borderColor: '#999', borderRadius: 4, padding: 8 },
  message: { paddingVertical: 8 },
});
