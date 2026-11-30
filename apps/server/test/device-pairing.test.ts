import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  randomBytes,
  toBase64Url,
} from '@molecular/protocol';
import {
  generatePairingPin,
  HttpDevicePairingShim,
  ShimHttpClient,
  SovereignIdentityShim,
  SpaceInfoSchema,
} from '@molecular/shims';
import { afterEach, describe, expect, it } from 'vitest';

import { createMolecularServer, type MolecularServerInstance } from '../src/server.js';

describe('Zero-Knowledge Single-Use Multi-Device Pairing Handoff (Stage 6.4a)', () => {
  const servers: MolecularServerInstance[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const s of servers.splice(0)) {
      await s.close();
    }
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('hands off an HPKE+PIN-encrypted device bundle once and deletes it atomically on read', async () => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'molecular-pairing-test-'));
    tempDirs.push(dataDir);

    const server = await createMolecularServer({
      config: {
        dataDir,
        port: 0,
        host: '127.0.0.1',
        coreDomain: 'app.localhost',
        storefrontDomain: 'sites.localhost',
        publicBaseUrl: 'http://127.0.0.1',
        vaultKek: randomBytes(32),
        enableDevHelpers: true,
        botChallenge: { mode: 'pow', powDifficulty: 0 },
      },
    });
    servers.push(server);

    const address = await server.start();

    // Existing device authenticates & registers its Space
    const ownerHttp = new ShimHttpClient({ baseUrl: address });
    const sovereign = new SovereignIdentityShim({ httpClient: ownerHttp });
    await sovereign.unlock({});
    await sovereign.authenticateWithServer(ownerHttp);

    const space = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX = generateX25519KeyPair();
    const dropbox = generateX25519KeyPair();
    const billing = generateEd25519KeyPair();

    await ownerHttp.requestJson('POST', '/api/v1/spaces', SpaceInfoSchema, {
      body: {
        spaceDid: space.did,
        subdomain: 'pairing-test',
        dropboxPubKey: toBase64Url(dropbox.publicKey),
      },
    });

    // New device generates ephemeral keys + token + 6-digit PIN
    const newDeviceSign = generateEd25519KeyPair();
    const newDeviceX25519 = generateX25519KeyPair();
    const pairingToken = toBase64Url(randomBytes(32));
    const pin = generatePairingPin();

    const unauthHttp = new ShimHttpClient({ baseUrl: address });
    const newDevicePairingShim = new HttpDevicePairingShim({ http: unauthHttp });

    // Before approval: pending
    const before = await newDevicePairingShim.pollPairingBundle({
      pairingToken,
      pin,
      targetDeviceDid: newDeviceSign.did,
      deviceX25519PrivateKey: newDeviceX25519.privateKey,
    });
    expect(before.status).toBe('pending');

    // Existing device publishes HPKE + PIN encrypted bundle
    const ownerPairingShim = new HttpDevicePairingShim({ http: ownerHttp });
    const bundle = {
      mode: 'sovereign-local' as const,
      spaceDid: space.did,
      stewardDid: steward.did,
      stewardX25519PubKey: toBase64Url(stewardX.publicKey),
      subdomain: 'pairing-test',
      billingAuthPrivateKey: toBase64Url(billing.privateKey),
      rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
      dropboxPrivateKey: toBase64Url(dropbox.privateKey),
      historicalEpochKeys: { '1': toBase64Url(randomBytes(32)) },
      createdAt: new Date().toISOString(),
    };

    const published = await ownerPairingShim.publishPairingBundle({
      request: {
        v: 1,
        t: pairingToken,
        d: newDeviceSign.did,
        x: toBase64Url(newDeviceX25519.publicKey),
        l: 'Safari on iOS',
      },
      pin,
      bundle,
      senderDid: steward.did,
      ttlSeconds: 180,
    });
    expect(published.ok).toBe(true);

    // New device polls and receives + decrypts the bundle
    const ready = await newDevicePairingShim.pollPairingBundle({
      pairingToken,
      pin,
      targetDeviceDid: newDeviceSign.did,
      deviceX25519PrivateKey: newDeviceX25519.privateKey,
    });
    expect(ready.status).toBe('ready');
    if (ready.status === 'ready') {
      expect(ready.bundle).toEqual(bundle);
    }

    // Second poll must return pending (single-use atomic delete)
    const replay = await newDevicePairingShim.pollPairingBundle({
      pairingToken,
      pin,
      targetDeviceDid: newDeviceSign.did,
      deviceX25519PrivateKey: newDeviceX25519.privateKey,
    });
    expect(replay.status).toBe('pending');
  });
});
