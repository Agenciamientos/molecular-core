import { describe, expect, it } from 'vitest';

import {
  createPersonaLinkAttestation,
  verifyPersonaLinkAttestation,
} from '../src/identity/attestation.js';
import {
  createRootMnemonic,
  deriveBillingAuthKey,
  derivePersonaKeyPair,
  deriveRootManifestEncryptionKey,
  deriveRootManifestSigningKey,
  isValidRootMnemonic,
  mnemonicToRootSeed,
} from '../src/identity/derivation.js';
import {
  generateDeviceWrappingKey,
  sealWithDeviceKey,
  unsealWithDeviceKey,
} from '../src/identity/device-keys.js';
import {
  decodeEd25519DidKey,
  encodeEd25519DidKey,
  isValidEd25519DidKey,
} from '../src/identity/did-key.js';
import {
  decryptRootManifest,
  encryptRootManifest,
  type RootManifest,
} from '../src/identity/manifest.js';
import { bytesToUtf8, fromBase64Url, toBase64Url, utf8ToBytes } from '../src/utils/bytes.js';

describe('Spec 01 — Identity & Personas', () => {
  it('encodes and decodes Ed25519 did:key deterministically', async () => {
    const mnemonic = createRootMnemonic();
    expect(isValidRootMnemonic(mnemonic)).toBe(true);
    expect(mnemonic.split(' ')).toHaveLength(24);

    const rootSeed = await mnemonicToRootSeed(mnemonic);
    const persona = await derivePersonaKeyPair(rootSeed, '550e8400-e29b-41d4-a716-446655440000');

    expect(persona.did.startsWith('did:key:z6Mk')).toBe(true);
    expect(isValidEd25519DidKey(persona.did)).toBe(true);
    expect(decodeEd25519DidKey(persona.did)).toEqual(persona.publicKey);
    expect(encodeEd25519DidKey(persona.publicKey)).toBe(persona.did);
  });

  it('derives distinct, deterministic, unlinkable keys per persona UUID and purpose', async () => {
    const mnemonic = createRootMnemonic();
    const seed = await mnemonicToRootSeed(mnemonic);

    const personaA1 = await derivePersonaKeyPair(seed, '550e8400-e29b-41d4-a716-446655440000');
    const personaA2 = await derivePersonaKeyPair(seed, '550E8400-E29B-41D4-A716-446655440000');
    const personaB = await derivePersonaKeyPair(seed, '6ba7b810-9dad-11d1-80b4-00c04fd430c8');
    const billing = await deriveBillingAuthKey(seed);
    const rootSign = await deriveRootManifestSigningKey(seed);

    expect(personaA1.did).toBe(personaA2.did);
    expect(personaA1.did).not.toBe(personaB.did);
    expect(personaA1.did).not.toBe(billing.did);
    expect(personaA1.did).not.toBe(rootSign.did);
  });

  it('encrypts and decrypts the Root Manifest with AES-256-GCM', async () => {
    const seed = await mnemonicToRootSeed(createRootMnemonic());
    const encKey = await deriveRootManifestEncryptionKey(seed);
    const persona = await derivePersonaKeyPair(seed, '550e8400-e29b-41d4-a716-446655440000');
    const space = await derivePersonaKeyPair(seed, '6ba7b810-9dad-11d1-80b4-00c04fd430c8');

    const manifest: RootManifest = {
      version: 1,
      updatedAt: '2026-11-28T19:30:00.000Z',
      personas: [
        {
          id: '550e8400-e29b-41d4-a716-446655440000',
          did: persona.did,
          label: 'Clínica Dental Pérez',
          accentColor: '#2563eb',
          spaces: [
            {
              spaceId: 'space-clinic-1',
              spaceDid: space.did,
              role: 'steward',
              joinedAt: '2026-11-28T19:30:00.000Z',
            },
          ],
        },
      ],
      devices: [
        {
          did: persona.did,
          label: 'Chrome on Linux',
          kind: 'local',
          addedAt: '2026-11-28T19:30:00.000Z',
          revokedAt: null,
        },
      ],
    };

    const encrypted = await encryptRootManifest(manifest, encKey);
    expect(encrypted.alg).toBe('AES-256-GCM');

    const decrypted = await decryptRootManifest(encrypted, encKey);
    expect(decrypted).toEqual(manifest);

    // Wrong key must fail decryption
    const otherSeed = await mnemonicToRootSeed(createRootMnemonic());
    const wrongKey = await deriveRootManifestEncryptionKey(otherSeed);
    await expect(decryptRootManifest(encrypted, wrongKey)).rejects.toThrow();
  });

  it('creates and verifies bidirectional selective persona-link attestations', async () => {
    const seed = await mnemonicToRootSeed(createRootMnemonic());
    const personaA = await derivePersonaKeyPair(seed, '550e8400-e29b-41d4-a716-446655440000');
    const personaB = await derivePersonaKeyPair(seed, '6ba7b810-9dad-11d1-80b4-00c04fd430c8');

    const attestation = createPersonaLinkAttestation(personaA, personaB);
    expect(verifyPersonaLinkAttestation(attestation)).toBe(true);

    // Tampering with timestamp must fail verification
    const tampered = { ...attestation, issuedAt: '2026-12-01T00:00:00.000Z' };
    expect(verifyPersonaLinkAttestation(tampered)).toBe(false);
  });

  it('decodes both padded and unpadded base64url strings (e.g. 65-byte VAPID public keys)', () => {
    const raw65 = new Uint8Array(65);
    raw65[0] = 0x04;
    for (let i = 1; i < 65; i += 1) {
      raw65[i] = i;
    }
    const padded = toBase64Url(raw65);
    const unpadded = padded.replace(/=+$/, '');
    expect(unpadded.length).toBe(87);
    expect(fromBase64Url(padded)).toEqual(raw65);
    expect(fromBase64Url(unpadded)).toEqual(raw65);
  });

  it('accepts Phase 1 default-homestead persona IDs and space kinds in RootManifest', async () => {
    const seed = await mnemonicToRootSeed(createRootMnemonic());
    const encKey = await deriveRootManifestEncryptionKey(seed);
    const persona = await derivePersonaKeyPair(seed, '550e8400-e29b-41d4-a716-446655440000');
    const space = await derivePersonaKeyPair(seed, '6ba7b810-9dad-11d1-80b4-00c04fd430c8');

    const manifest: RootManifest = {
      version: 1,
      updatedAt: '2026-11-30T11:30:00.000Z',
      personas: [
        {
          id: 'default-homestead',
          did: persona.did,
          label: 'My Homestead',
          spaces: [
            {
              spaceId: 'default',
              spaceDid: space.did,
              role: 'steward',
              kind: 'homestead',
              label: 'Storefront',
              joinedAt: '2026-11-30T11:30:00.000Z',
            },
          ],
        },
      ],
      devices: [
        {
          did: persona.did,
          label: 'Firefox on Linux',
          kind: 'local',
          x25519PubKey: toBase64Url(new Uint8Array(32).fill(7)),
          addedAt: '2026-11-30T11:30:00.000Z',
          revokedAt: null,
        },
      ],
    };

    const encrypted = await encryptRootManifest(manifest, encKey);
    const decrypted = await decryptRootManifest(encrypted, encKey);
    expect(decrypted).toEqual(manifest);
  });

  it('seals and unseals local session bytes with a non-extractable WebCrypto device key', async () => {
    const wrappingKey = await generateDeviceWrappingKey();
    expect(wrappingKey.extractable).toBe(false);

    const secret = utf8ToBytes(JSON.stringify({ deviceDid: 'did:key:z6MkTest', ok: true }));
    const sealed = await sealWithDeviceKey(wrappingKey, secret, 'molecular/device-session/v1');
    const unsealed = await unsealWithDeviceKey(wrappingKey, sealed, 'molecular/device-session/v1');
    expect(bytesToUtf8(unsealed)).toBe(bytesToUtf8(secret));

    // Wrong AAD must reject decryption
    await expect(
      unsealWithDeviceKey(wrappingKey, sealed, 'molecular/device-session/wrong'),
    ).rejects.toThrow();
  });
});
