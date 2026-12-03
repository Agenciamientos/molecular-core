import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  generateEd25519KeyPair,
  generateEpochKey,
  generateX25519KeyPair,
  randomBytes,
  toBase64Url,
} from '@molecular/protocol';
import { afterEach, describe, expect, it } from 'vitest';

import {
  buildKeystoreFromPairing,
  DEFAULT_NODE_QUOTA_BYTES,
  getKeystorePath,
  loadNodeKeystore,
  saveNodeKeystore,
} from '../src/keystore.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-ks-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Node Keystore', () => {
  it('returns null when keystore does not exist', async () => {
    const dir = await makeTempDir();
    expect(await loadNodeKeystore(dir)).toBeNull();
  });

  it('builds, saves with 0600 permissions, and reloads paired node identity', async () => {
    const dir = await makeTempDir();
    const deviceSign = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const spaceKey = generateEd25519KeyPair();
    const stewardKey = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const billingKey = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();
    const epoch1 = generateEpochKey();
    const manifestKey = randomBytes(32);

    const ksData = buildKeystoreFromPairing({
      serverUrl: 'https://app.molpub.online/',
      appBaseUrl: 'https://app.molpub.online/',
      deviceLabel: 'Raspberry Pi Node',
      deviceSign,
      deviceX25519,
      bundle: {
        mode: 'sovereign-local',
        spaceDid: spaceKey.did,
        stewardDid: stewardKey.did,
        stewardX25519PubKey: toBase64Url(stewardX25519.publicKey),
        subdomain: 'home',
        billingAuthPrivateKey: toBase64Url(billingKey.privateKey),
        rootManifestEncryptionKey: toBase64Url(manifestKey),
        dropboxPrivateKey: toBase64Url(dropboxKey.privateKey),
        historicalEpochKeys: { '1': toBase64Url(epoch1) },
      },
    });

    expect(ksData.billingAuthKey.did).toBe(billingKey.did);
    expect(ksData.quotaBytes).toBe(DEFAULT_NODE_QUOTA_BYTES);

    const savedPath = await saveNodeKeystore(dir, ksData);
    expect(savedPath).toBe(getKeystorePath(dir));

    const stat = await fs.stat(savedPath);
    expect(stat.mode & 0o777).toBe(0o600);

    const loaded = await loadNodeKeystore(dir);
    expect(loaded).not.toBeNull();
    expect(loaded!.deviceSign.did).toBe(deviceSign.did);
    expect(loaded!.billingAuthKey.did).toBe(billingKey.did);
    expect(loaded!.spaceDid).toBe(spaceKey.did);
    expect(loaded!.serverUrl).toBe('https://app.molpub.online');
    expect(loaded!.historicalEpochKeys[1]).toEqual(epoch1);
  });
});
