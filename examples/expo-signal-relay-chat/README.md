# Expo chat example

This example is a one-screen chat app for iOS and Android. Each installed app
is one identity on a Sandbox environment of the OpenE2EE Signal Protocol
Relay. Install the app on two devices or simulators. Then each device can
send encrypted messages to the account ID of the other device.

The app keeps its state in an encrypted SQLCipher database with
`expoStore()`. `ExpoSecureStoreSignalProtocolSecretVault` keeps the database
key in Expo SecureStore: the iOS Keychain or the Android Keystore. The app
keeps its Sandbox account when it starts again.

## Requirements

- A native development build. SQLCipher needs native code, so this example
  does not run in Expo Go. `app.json` enables SQLCipher in the `expo-sqlite`
  plugin.
- Xcode for iOS, or Android Studio for Android.
- An OpenE2EE account. `oe auth login` opens a browser to sign in.

## Run the example

```bash
npx @open-e2ee/oe@latest auth login
npx @open-e2ee/oe@latest new
npm install
npx expo run:ios
```

For Android, run `npx expo run:android` in place of `npx expo run:ios`.

`oe new` creates a Relay project and its Sandbox environment. It writes the
Sandbox connection URL to `EXPO_PUBLIC_OPEN_E2EE_SIGNAL_RELAY_URL` in
`.env.local`, because this package depends on `expo`. It also writes
`open-e2ee.config.ts` and adds `@open-e2ee/oe` to `devDependencies`. If the
project exists, run `oe link PROJECT_SLUG` in place of `oe new`.

The connection URL is public configuration. It is not a credential. Expo puts
the value in the app bundle. `.gitignore` keeps `.env.local` out of Git.

## Send a message

1. Start the app on two devices or simulators.
2. Copy the account ID that one device shows.
3. On the other device, paste the account ID, type a message, and tap
   **Send**.

The first device shows the account ID of the sender and the decrypted
message.

`index.ts` loads `react-native-get-random-values` before the other modules.
The SDK reads random bytes from the global `crypto.getRandomValues`.

Each installed app uses one of the test accounts of the Sandbox environment.
The [Sandbox boundary](https://docs.open-e2ee.dev/signal-relay#sandbox-boundary)
gives the number.

## Production

`hostedSignalProtocolRelaySandboxIdentity()` works only in a Sandbox
environment. A Production environment needs an explicit identity mode. Read
[Identity and authentication](https://docs.open-e2ee.dev/signal-relay/identity)
and the [Expo guide](https://docs.open-e2ee.dev/start/expo).
