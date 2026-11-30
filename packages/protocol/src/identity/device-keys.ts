import { z } from 'zod';

import {
  fromBase64Url,
  randomBytes,
  toArrayBuffer,
  toBase64Url,
  utf8ToBytes,
} from '../utils/bytes.js';

const DEVICE_SEAL_IV_BYTES = 12;

export const DeviceSealedPayloadSchema = z.object({
  version: z.literal(1),
  alg: z.literal('AES-256-GCM'),
  iv: z.string().min(1),
  ciphertext: z.string().min(1),
});
export type DeviceSealedPayload = z.infer<typeof DeviceSealedPayloadSchema>;

/**
 * Generates a non-extractable WebCrypto AES-256-GCM key intended to live inside
 * browser IndexedDB (via Structured Clone) so operational device keys are never
 * stored in plaintext and the wrapping key material cannot be exported by scripts.
 */
export async function generateDeviceWrappingKey(): Promise<CryptoKey> {
  return globalThis.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Encrypts sensitive local session bytes under a non-extractable device CryptoKey
 * with explicit domain-separated AAD.
 */
export async function sealWithDeviceKey(
  wrappingKey: CryptoKey,
  plaintext: Uint8Array,
  aad: string,
): Promise<DeviceSealedPayload> {
  if (!aad) {
    throw new Error('Device seal AAD must be non-empty.');
  }
  const iv = randomBytes(DEVICE_SEAL_IV_BYTES);
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(utf8ToBytes(aad)),
    },
    wrappingKey,
    toArrayBuffer(plaintext),
  );

  return {
    version: 1,
    alg: 'AES-256-GCM',
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
}

/**
 * Decrypts a device-sealed payload using the browser's non-extractable CryptoKey.
 */
export async function unsealWithDeviceKey(
  wrappingKey: CryptoKey,
  payload: DeviceSealedPayload,
  aad: string,
): Promise<Uint8Array> {
  if (!aad) {
    throw new Error('Device unseal AAD must be non-empty.');
  }
  const parsed = DeviceSealedPayloadSchema.parse(payload);
  const plaintext = await globalThis.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(fromBase64Url(parsed.iv)),
      additionalData: toArrayBuffer(utf8ToBytes(aad)),
    },
    wrappingKey,
    toArrayBuffer(fromBase64Url(parsed.ciphertext)),
  );
  return new Uint8Array(plaintext);
}
