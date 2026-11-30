import { z } from 'zod';

import {
  bytesToUtf8,
  fromBase64Url,
  randomBytes,
  toArrayBuffer,
  toBase64Url,
  utf8ToBytes,
} from '../utils/bytes.js';
import { isValidEd25519DidKey } from './did-key.js';

const MANIFEST_AAD = utf8ToBytes('molecular/v1/root-manifest');
const AES_GCM_IV_BYTES = 12;

const DidKeyStringSchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Must be a valid Ed25519 did:key identifier.',
});

export const SpaceKindSchema = z.enum(['homestead', 'chat', 'group']);
export type SpaceKind = z.infer<typeof SpaceKindSchema>;

export const PersonaSpaceRefSchema = z.object({
  spaceId: z.string().min(1),
  spaceDid: DidKeyStringSchema,
  role: z.enum(['steward', 'member', 'guest']),
  kind: SpaceKindSchema.optional(),
  label: z.string().min(1).max(120).optional(),
  joinedAt: z.string().datetime(),
});
export type PersonaSpaceRef = z.infer<typeof PersonaSpaceRefSchema>;

export const PersonaRecordSchema = z.object({
  id: z.union([z.literal('default-homestead'), z.string().uuid()]),
  did: DidKeyStringSchema,
  label: z.string().min(1).max(120),
  accentColor: z
    .string()
    .regex(/^#[0-9a-fA-F]{6}$/)
    .optional(),
  spaces: z.array(PersonaSpaceRefSchema),
});
export type PersonaRecord = z.infer<typeof PersonaRecordSchema>;

export const DeviceRecordSchema = z.object({
  did: DidKeyStringSchema,
  label: z.string().min(1).max(120),
  kind: z.enum(['local', 'custodial']),
  x25519PubKey: z.string().min(1).optional(),
  addedAt: z.string().datetime(),
  revokedAt: z.string().datetime().nullable(),
});
export type DeviceRecord = z.infer<typeof DeviceRecordSchema>;

export const RootManifestSchema = z.object({
  version: z.literal(1),
  updatedAt: z.string().datetime(),
  personas: z.array(PersonaRecordSchema),
  devices: z.array(DeviceRecordSchema),
});

export type RootManifest = z.infer<typeof RootManifestSchema>;

export const EncryptedRootManifestSchema = z.object({
  version: z.literal(1),
  alg: z.literal('AES-256-GCM'),
  iv: z.string().min(1),
  ciphertext: z.string().min(1),
});

export type EncryptedRootManifest = z.infer<typeof EncryptedRootManifestSchema>;

async function importAesGcmKey(rawKey: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  if (rawKey.length !== 32) {
    throw new RangeError(`Expected 32-byte AES-256-GCM key, received ${rawKey.length} bytes.`);
  }
  return globalThis.crypto.subtle.importKey('raw', toArrayBuffer(rawKey), 'AES-GCM', false, usages);
}

export async function encryptRootManifest(
  manifest: RootManifest,
  encryptionKey: Uint8Array,
): Promise<EncryptedRootManifest> {
  const validated = RootManifestSchema.parse(manifest);
  const key = await importAesGcmKey(encryptionKey, ['encrypt']);
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const plaintext = utf8ToBytes(JSON.stringify(validated));

  const ciphertext = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(MANIFEST_AAD),
    },
    key,
    toArrayBuffer(plaintext),
  );

  return {
    version: 1,
    alg: 'AES-256-GCM',
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
}

export async function decryptRootManifest(
  encrypted: EncryptedRootManifest,
  encryptionKey: Uint8Array,
): Promise<RootManifest> {
  const parsedEnvelope = EncryptedRootManifestSchema.parse(encrypted);
  const key = await importAesGcmKey(encryptionKey, ['decrypt']);
  const iv = fromBase64Url(parsedEnvelope.iv);
  const ciphertext = fromBase64Url(parsedEnvelope.ciphertext);

  const plaintext = await globalThis.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(MANIFEST_AAD),
    },
    key,
    toArrayBuffer(ciphertext),
  );

  const json: unknown = JSON.parse(bytesToUtf8(new Uint8Array(plaintext)));
  return RootManifestSchema.parse(json);
}
