import { ed25519, x25519 } from '@noble/curves/ed25519';
import { generateMnemonic, mnemonicToSeed, validateMnemonic } from '@scure/bip39';
import { wordlist as englishWordlist } from '@scure/bip39/wordlists/english';

import { toArrayBuffer, utf8ToBytes } from '../utils/bytes.js';
import { encodeEd25519DidKey } from './did-key.js';

const HKDF_SALT = utf8ToBytes('molecular/v1');
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface Ed25519KeyPair {
  did: string;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface X25519KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

/**
 * Generates a standard 24-word (256-bit entropy) BIP-39 mnemonic.
 */
export function createRootMnemonic(): string {
  return generateMnemonic(englishWordlist, 256);
}

export function isValidRootMnemonic(mnemonic: string): boolean {
  return validateMnemonic(mnemonic.trim(), englishWordlist);
}

/**
 * Converts a BIP-39 mnemonic into a 64-byte root seed.
 */
export async function mnemonicToRootSeed(mnemonic: string, passphrase = ''): Promise<Uint8Array> {
  const normalized = mnemonic.trim();
  if (!validateMnemonic(normalized, englishWordlist)) {
    throw new Error('Invalid BIP-39 mnemonic.');
  }
  return mnemonicToSeed(normalized, passphrase);
}

/**
 * HKDF-SHA256 (RFC 5869) using native WebCrypto with strict protocol salt.
 */
export async function hkdfDeriveBytes(
  ikm: Uint8Array,
  info: string,
  lengthBytes = 32,
): Promise<Uint8Array> {
  if (ikm.length < 32) {
    throw new RangeError('Input key material must be at least 32 bytes.');
  }

  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(ikm),
    'HKDF',
    false,
    ['deriveBits'],
  );

  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(HKDF_SALT),
      info: toArrayBuffer(utf8ToBytes(info)),
    },
    baseKey,
    lengthBytes * 8,
  );

  return new Uint8Array(bits);
}

function ed25519KeyPairFromSeed(seed32: Uint8Array): Ed25519KeyPair {
  const publicKey = ed25519.getPublicKey(seed32);
  return {
    did: encodeEd25519DidKey(publicKey),
    publicKey,
    privateKey: seed32,
  };
}

export async function deriveRootManifestEncryptionKey(rootSeed: Uint8Array): Promise<Uint8Array> {
  return hkdfDeriveBytes(rootSeed, 'root-manifest/enc', 32);
}

export async function deriveRootManifestSigningKey(rootSeed: Uint8Array): Promise<Ed25519KeyPair> {
  const seed = await hkdfDeriveBytes(rootSeed, 'root-manifest/sign', 32);
  return ed25519KeyPairFromSeed(seed);
}

export async function deriveBillingAuthKey(rootSeed: Uint8Array): Promise<Ed25519KeyPair> {
  const seed = await hkdfDeriveBytes(rootSeed, 'billing-auth', 32);
  return ed25519KeyPairFromSeed(seed);
}

/**
 * Deterministically derives an unlinkable Persona Ed25519 keypair from rootSeed
 * and a random persona UUID (Spec 01).
 */
export async function derivePersonaKeyPair(
  rootSeed: Uint8Array,
  personaUuid: string,
): Promise<Ed25519KeyPair> {
  if (!UUID_REGEX.test(personaUuid)) {
    throw new Error(`Persona ID must be a valid UUID, received "${personaUuid}".`);
  }
  const normalizedUuid = personaUuid.toLowerCase();
  const seed = await hkdfDeriveBytes(rootSeed, `persona/${normalizedUuid}/sign`, 32);
  return ed25519KeyPairFromSeed(seed);
}

export function ed25519KeyPairFromPrivateKey(privateKey: Uint8Array): Ed25519KeyPair {
  if (privateKey.byteLength !== 32) {
    throw new RangeError(`Expected 32-byte Ed25519 private key, received ${privateKey.byteLength} bytes.`);
  }
  return ed25519KeyPairFromSeed(privateKey.slice());
}

export function x25519KeyPairFromPrivateKey(privateKey: Uint8Array): X25519KeyPair {
  if (privateKey.byteLength !== 32) {
    throw new RangeError(`Expected 32-byte X25519 private key, received ${privateKey.byteLength} bytes.`);
  }
  const copy = privateKey.slice();
  return {
    publicKey: x25519.getPublicKey(copy),
    privateKey: copy,
  };
}

export function generateEd25519KeyPair(): Ed25519KeyPair {
  const privateKey = ed25519.utils.randomPrivateKey();
  return ed25519KeyPairFromSeed(privateKey);
}

export function generateX25519KeyPair(): X25519KeyPair {
  const privateKey = x25519.utils.randomPrivateKey();
  const publicKey = x25519.getPublicKey(privateKey);
  return { publicKey, privateKey };
}
