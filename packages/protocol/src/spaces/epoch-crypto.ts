import { x25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import {
  fromBase64Url,
  randomBytes,
  toArrayBuffer,
  toBase64Url,
  utf8ToBytes,
} from '../utils/bytes.js';
import { hkdfDeriveBytes } from '../identity/derivation.js';

const AES_GCM_IV_BYTES = 12;
const EPOCH_KEY_BYTES = 32;

export const EncryptedAppRecordSchema = z.object({
  version: z.literal(1),
  alg: z.literal('AES-256-GCM'),
  epochId: z.number().int().min(1),
  iv: z.string().min(1),
  ciphertext: z.string().min(1),
});
export type EncryptedAppRecord = z.infer<typeof EncryptedAppRecordSchema>;

export const WrappedEpochKeySchema = z.object({
  version: z.literal(1),
  alg: z.literal('X25519-HKDF-SHA256-AES256GCM'),
  epk: z.string().min(1),
  iv: z.string().min(1),
  ciphertext: z.string().min(1),
});
export type WrappedEpochKey = z.infer<typeof WrappedEpochKeySchema>;

export interface AppRecordContext {
  spaceDid: string;
  appId: string;
  epochId: number;
}

export function generateEpochKey(): Uint8Array {
  return randomBytes(EPOCH_KEY_BYTES);
}

function recordAad(ctx: AppRecordContext): Uint8Array {
  return utf8ToBytes(`molecular/v1/app-record:${ctx.spaceDid}:${ctx.appId}:epoch:${ctx.epochId}`);
}

function wrapAad(spaceDid: string, epochId: number): Uint8Array {
  return utf8ToBytes(`molecular/v1/epoch-wrap:${spaceDid}:epoch:${epochId}`);
}

async function importAesKey(raw: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  if (raw.length !== EPOCH_KEY_BYTES) {
    throw new RangeError(`Expected ${EPOCH_KEY_BYTES}-byte AES key, got ${raw.length}.`);
  }
  return globalThis.crypto.subtle.importKey('raw', toArrayBuffer(raw), 'AES-GCM', false, usages);
}

/**
 * Encrypts a private app record with the Space's current epoch symmetric key (Spec 02 §5).
 */
export async function encryptAppRecord(
  plaintext: Uint8Array,
  epochKey: Uint8Array,
  ctx: AppRecordContext,
): Promise<EncryptedAppRecord> {
  const key = await importAesKey(epochKey, ['encrypt']);
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const ct = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(recordAad(ctx)),
    },
    key,
    toArrayBuffer(plaintext),
  );

  return {
    version: 1,
    alg: 'AES-256-GCM',
    epochId: ctx.epochId,
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ct)),
  };
}

export async function decryptAppRecord(
  record: EncryptedAppRecord,
  epochKey: Uint8Array,
  ctx: AppRecordContext,
): Promise<Uint8Array> {
  const parsed = EncryptedAppRecordSchema.parse(record);
  if (parsed.epochId !== ctx.epochId) {
    throw new Error(`Epoch mismatch: record is epoch ${parsed.epochId}, expected ${ctx.epochId}.`);
  }

  const key = await importAesKey(epochKey, ['decrypt']);
  const pt = await globalThis.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(fromBase64Url(parsed.iv)),
      additionalData: toArrayBuffer(recordAad(ctx)),
    },
    key,
    toArrayBuffer(fromBase64Url(parsed.ciphertext)),
  );

  return new Uint8Array(pt);
}

/**
 * Wraps a 32-byte epoch symmetric key for a specific authorized member/device X25519 public key.
 */
export async function wrapEpochKeyForRecipient(
  epochKey: Uint8Array,
  recipientX25519PublicKey: Uint8Array,
  spaceDid: string,
  epochId: number,
): Promise<WrappedEpochKey> {
  if (epochKey.length !== EPOCH_KEY_BYTES) {
    throw new RangeError(`Expected ${EPOCH_KEY_BYTES}-byte epoch key.`);
  }

  const ephemeralPriv = x25519.utils.randomPrivateKey();
  const ephemeralPub = x25519.getPublicKey(ephemeralPriv);
  const sharedSecret = x25519.getSharedSecret(ephemeralPriv, recipientX25519PublicKey);
  const kekBytes = await hkdfDeriveBytes(sharedSecret, `epoch-kek:${spaceDid}:${epochId}`, 32);
  const kek = await importAesKey(kekBytes, ['encrypt']);
  const iv = randomBytes(AES_GCM_IV_BYTES);

  const ct = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(wrapAad(spaceDid, epochId)),
    },
    kek,
    toArrayBuffer(epochKey),
  );

  return {
    version: 1,
    alg: 'X25519-HKDF-SHA256-AES256GCM',
    epk: toBase64Url(ephemeralPub),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ct)),
  };
}

export async function unwrapEpochKey(
  wrapped: WrappedEpochKey,
  recipientX25519PrivateKey: Uint8Array,
  spaceDid: string,
  epochId: number,
): Promise<Uint8Array> {
  const parsed = WrappedEpochKeySchema.parse(wrapped);
  const ephemeralPub = fromBase64Url(parsed.epk);
  const sharedSecret = x25519.getSharedSecret(recipientX25519PrivateKey, ephemeralPub);
  const kekBytes = await hkdfDeriveBytes(sharedSecret, `epoch-kek:${spaceDid}:${epochId}`, 32);
  const kek = await importAesKey(kekBytes, ['decrypt']);

  const pt = await globalThis.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(fromBase64Url(parsed.iv)),
      additionalData: toArrayBuffer(wrapAad(spaceDid, epochId)),
    },
    kek,
    toArrayBuffer(fromBase64Url(parsed.ciphertext)),
  );

  return new Uint8Array(pt);
}
