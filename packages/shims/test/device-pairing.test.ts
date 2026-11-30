import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  randomBytes,
  toBase64Url,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  decryptPairingBundleWithPin,
  encodePairingRequestCode,
  encryptPairingBundleWithPin,
  generatePairingPin,
  parsePairingRequestCode,
} from '../src/identity/http-device-pairing-shim.js';

describe('Multi-Device QR/PIN Pairing crypto & request codec (Stage 6.4a)', () => {
  it('encodes and parses pairing requests from full URLs, #pair= fragments, and raw codes', () => {
    const device = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const token = toBase64Url(randomBytes(32));

    const request = {
      v: 1 as const,
      t: token,
      d: device.did,
      x: toBase64Url(deviceX25519.publicKey),
      l: 'Firefox on Linux',
    };

    const rawCode = encodePairingRequestCode(request);
    expect(parsePairingRequestCode(rawCode)).toEqual(request);
    expect(parsePairingRequestCode(`#pair=${rawCode}`)).toEqual(request);
    expect(
      parsePairingRequestCode(`https://app.molpub.online/settings/security#pair=${rawCode}`),
    ).toEqual(request);
  });

  it('encrypts and decrypts pairing bundles with a 6-digit PIN and enforces AAD binding', async () => {
    const space = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX = generateX25519KeyPair();
    const billing = generateEd25519KeyPair();
    const dropbox = generateX25519KeyPair();
    const targetDevice = generateEd25519KeyPair();
    const otherDevice = generateEd25519KeyPair();
    const pairingToken = toBase64Url(randomBytes(32));
    const pin = generatePairingPin();
    expect(pin).toMatch(/^\d{6}$/);

    const bundle = {
      mode: 'sovereign-local' as const,
      spaceDid: space.did,
      stewardDid: steward.did,
      stewardX25519PubKey: toBase64Url(stewardX.publicKey),
      subdomain: 'clinic',
      billingAuthPrivateKey: toBase64Url(billing.privateKey),
      rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
      dropboxPrivateKey: toBase64Url(dropbox.privateKey),
      historicalEpochKeys: {
        '1': toBase64Url(randomBytes(32)),
        '2': toBase64Url(randomBytes(32)),
      },
      createdAt: new Date().toISOString(),
    };

    const spacedPin = `${pin.slice(0, 3)} ${pin.slice(3)}`;
    const encrypted = await encryptPairingBundleWithPin({
      bundle,
      pin: spacedPin,
      pairingToken,
      targetDeviceDid: targetDevice.did,
      iterations: 100_000,
    });

    const decrypted = await decryptPairingBundleWithPin({
      payload: encrypted,
      pin,
      pairingToken,
      targetDeviceDid: targetDevice.did,
    });
    expect(decrypted).toEqual(bundle);

    // Wrong PIN fails
    await expect(
      decryptPairingBundleWithPin({
        payload: encrypted,
        pin: pin === '000000' ? '111111' : '000000',
        pairingToken,
        targetDeviceDid: targetDevice.did,
      }),
    ).rejects.toThrow();

    // Tampered targetDeviceDid AAD fails
    await expect(
      decryptPairingBundleWithPin({
        payload: encrypted,
        pin,
        pairingToken,
        targetDeviceDid: otherDevice.did,
      }),
    ).rejects.toThrow();
  });
});
