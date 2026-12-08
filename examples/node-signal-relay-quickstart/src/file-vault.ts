import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { SignalProtocolLocalSecretVault } from '@open-e2ee/signal-protocol-sdk';

/**
 * A vault that keeps its secrets as hex in one JSON file. It declares no
 * custody, so the store reports the key custody `same-origin`: the database
 * key is on the same disk as the database.
 */
export function fileVault(file: string): SignalProtocolLocalSecretVault {
  async function read(): Promise<Record<string, string>> {
    try {
      return JSON.parse(await readFile(file, 'utf8')) as Record<string, string>;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return {};
      throw error;
    }
  }

  async function write(secrets: Record<string, string>): Promise<void> {
    await mkdir(dirname(file), { recursive: true, mode: 0o700 });
    const next = `${file}.next`;
    await writeFile(next, JSON.stringify(secrets), { mode: 0o600 });
    await rename(next, file);
  }

  return {
    async getSecret(name) {
      const value = (await read())[name];
      return value === undefined ? null : Uint8Array.from(Buffer.from(value, 'hex'));
    },
    async setSecret(name, value) {
      await write({ ...(await read()), [name]: Buffer.from(value).toString('hex') });
    },
    async deleteSecret(name) {
      const { [name]: _deleted, ...rest } = await read();
      await write(rest);
    },
  };
}
