import {
  bytesToUtf8,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';

import { type PinWrappedVault, PinWrappedVaultSchema } from '../wire/schemas.js';

const DEFAULT_PBKDF2_ITERATIONS = 310_000;

async function derivePinAesKey(
  pin: string,
  salt: Uint8Array,
  iterations: number,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    utf8ToBytes(pin) as BufferSource,
    'PBKDF2',
    false,
    ['deriveKey'],
  );

  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usage,
  );
}

/**
 * Encrypts a BIP-39 mnemonic client-side with a user PIN/passphrase before storing
 * on the custodial recovery shim (zero-knowledge recovery layer).
 */
export async function wrapMnemonicWithPin(
  mnemonic: string,
  pin: string,
  iterations: number = DEFAULT_PBKDF2_ITERATIONS,
): Promise<PinWrappedVault> {
  if (pin.length < 4) {
    throw new Error('Recovery PIN/passphrase must be at least 4 characters.');
  }

  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await derivePinAesKey(pin, salt, iterations, ['encrypt']);
  const ciphertext = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      key,
      utf8ToBytes(mnemonic) as BufferSource,
    ),
  );

  return PinWrappedVaultSchema.parse({
    kdf: 'PBKDF2-SHA256',
    iterations,
    salt: toBase64Url(salt),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(ciphertext),
  });
}

/**
 * Unwraps a PIN/passphrase-encrypted recovery vault locally on the client.
 */
export async function unwrapMnemonicWithPin(
  vault: PinWrappedVault,
  pin: string,
): Promise<string> {
  const parsed = PinWrappedVaultSchema.parse(vault);
  const salt = fromBase64Url(parsed.salt);
  const iv = fromBase64Url(parsed.iv);
  const ciphertext = fromBase64Url(parsed.ciphertext);
  const key = await derivePinAesKey(pin, salt, parsed.iterations, ['decrypt']);

  const plaintext = new Uint8Array(
    await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      key,
      ciphertext as BufferSource,
    ),
  );

  return bytesToUtf8(plaintext);
}
