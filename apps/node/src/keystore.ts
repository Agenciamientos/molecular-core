import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  type CapabilityToken,
  CapabilityTokenSchema,
  type Ed25519KeyPair,
  ed25519KeyPairFromPrivateKey,
  encodeEd25519DidKey,
  fromBase64Url,
  isValidEd25519DidKey,
  toBase64Url,
  type X25519KeyPair,
} from '@molecular/protocol';
import { z } from 'zod';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const DEFAULT_NODE_QUOTA_BYTES = 10 * 1024 * 1024 * 1024; // 10 GB (sensible default for files)

export const NodeKeystoreSchema = z.object({
  version: z.literal(1),
  serverUrl: z.string().url(),
  appBaseUrl: z.string().url(),
  deviceLabel: z.string().min(1).max(120),
  deviceSign: z.object({
    did: DidKeySchema,
    publicKey: z.string().min(1),
    privateKey: z.string().min(1),
  }),
  deviceX25519: z.object({
    publicKey: z.string().min(1),
    privateKey: z.string().min(1),
  }),
  mode: z.enum(['custodial', 'sovereign-local']),
  spaceDid: DidKeySchema,
  stewardDid: DidKeySchema,
  stewardX25519PubKey: z.string().min(1),
  subdomain: z.string().nullable(),
  billingAuthKey: z
    .object({
      did: DidKeySchema,
      publicKey: z.string().min(1),
      privateKey: z.string().min(1),
    })
    .optional(),
  rootManifestEncryptionKey: z.string().min(1),
  dropboxPrivateKey: z.string().min(1).optional(),
  capability: CapabilityTokenSchema.optional(),
  historicalEpochKeys: z.record(z.string(), z.string().min(1)),
  quotaBytes: z.number().int().positive().default(DEFAULT_NODE_QUOTA_BYTES),
  pairedAt: z.string().datetime(),
});
export type NodeKeystoreData = z.infer<typeof NodeKeystoreSchema>;

export const EncryptedNodeKeystoreSchema = z.object({
  version: z.literal(1),
  encrypted: z.literal(true),
  kdf: z.literal('scrypt'),
  scryptParams: z.object({
    N: z.number().int().positive(),
    r: z.number().int().positive(),
    p: z.number().int().positive(),
  }),
  salt: z.string().min(1),
  iv: z.string().min(1),
  authTag: z.string().min(1),
  ciphertext: z.string().min(1),
});
export type EncryptedNodeKeystoreData = z.infer<typeof EncryptedNodeKeystoreSchema>;

export class KeystorePassphraseRequiredError extends Error {
  constructor(
    message = 'Keystore is encrypted. Provide --passphrase-file <path> or MOLECULAR_NODE_PASSPHRASE.',
  ) {
    super(message);
    this.name = 'KeystorePassphraseRequiredError';
  }
}

const KEYSTORE_AAD = Buffer.from('molecular-node-keystore-v1', 'utf8');
const DEFAULT_SCRYPT_PARAMS = { N: 16_384, r: 8, p: 1 } as const;

export function encryptNodeKeystoreData(
  data: NodeKeystoreData,
  passphrase: string,
): EncryptedNodeKeystoreData {
  if (!passphrase) {
    throw new Error('Passphrase must not be empty.');
  }
  const validated = NodeKeystoreSchema.parse(data);
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(passphrase, salt, 32, DEFAULT_SCRYPT_PARAMS);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(KEYSTORE_AAD);
  const plaintext = Buffer.from(JSON.stringify(validated), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return EncryptedNodeKeystoreSchema.parse({
    version: 1,
    encrypted: true,
    kdf: 'scrypt',
    scryptParams: { ...DEFAULT_SCRYPT_PARAMS },
    salt: toBase64Url(salt),
    iv: toBase64Url(iv),
    authTag: toBase64Url(authTag),
    ciphertext: toBase64Url(ciphertext),
  });
}

export function decryptNodeKeystoreData(
  envelope: EncryptedNodeKeystoreData,
  passphrase: string,
): NodeKeystoreData {
  const parsed = EncryptedNodeKeystoreSchema.parse(envelope);
  const salt = Buffer.from(fromBase64Url(parsed.salt));
  const iv = Buffer.from(fromBase64Url(parsed.iv));
  const authTag = Buffer.from(fromBase64Url(parsed.authTag));
  const ciphertext = Buffer.from(fromBase64Url(parsed.ciphertext));
  const key = crypto.scryptSync(passphrase, salt, 32, parsed.scryptParams);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(KEYSTORE_AAD);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return NodeKeystoreSchema.parse(JSON.parse(plaintext.toString('utf8')) as unknown);
  } catch {
    throw new Error('Failed to decrypt keystore: invalid passphrase or corrupted file.');
  }
}

export interface LoadedNodeIdentity {
  raw: NodeKeystoreData;
  serverUrl: string;
  appBaseUrl: string;
  deviceLabel: string;
  deviceSign: Ed25519KeyPair;
  deviceX25519: X25519KeyPair;
  mode: 'custodial' | 'sovereign-local';
  spaceDid: string;
  stewardDid: string;
  stewardX25519PubKey: Uint8Array;
  subdomain: string | null;
  billingAuthKey?: Ed25519KeyPair;
  rootManifestEncryptionKey: Uint8Array;
  dropboxPrivateKey?: Uint8Array;
  capability?: CapabilityToken;
  historicalEpochKeys: Record<number, Uint8Array>;
  quotaBytes: number;
  pairedAt: string;
}

export function resolveDefaultDataDir(env: NodeJS.ProcessEnv = process.env): string {
  const fromEnv = env.MOLECULAR_NODE_DATA_DIR?.trim();
  if (fromEnv) {
    return path.resolve(fromEnv);
  }
  const xdg = env.XDG_DATA_HOME?.trim();
  if (xdg) {
    return path.join(path.resolve(xdg), 'molecular-node');
  }
  return path.join(os.homedir(), '.local', 'share', 'molecular-node');
}

export function getKeystorePath(dataDir: string): string {
  return path.join(path.resolve(dataDir), 'keystore.json');
}

export function decodeNodeKeystore(raw: NodeKeystoreData): LoadedNodeIdentity {
  const parsed = NodeKeystoreSchema.parse(raw);

  const deviceSignPub = fromBase64Url(parsed.deviceSign.publicKey);
  const deviceSignPriv = fromBase64Url(parsed.deviceSign.privateKey);
  if (encodeEd25519DidKey(deviceSignPub) !== parsed.deviceSign.did) {
    throw new Error('Keystore deviceSign.did does not match deviceSign.publicKey.');
  }

  let billingAuthKey: Ed25519KeyPair | undefined;
  if (parsed.billingAuthKey) {
    const billingPub = fromBase64Url(parsed.billingAuthKey.publicKey);
    const billingPriv = fromBase64Url(parsed.billingAuthKey.privateKey);
    if (encodeEd25519DidKey(billingPub) !== parsed.billingAuthKey.did) {
      throw new Error('Keystore billingAuthKey.did does not match billingAuthKey.publicKey.');
    }
    billingAuthKey = {
      did: parsed.billingAuthKey.did,
      publicKey: billingPub,
      privateKey: billingPriv,
    };
  }

  const historicalEpochKeys: Record<number, Uint8Array> = {};
  for (const [k, v] of Object.entries(parsed.historicalEpochKeys)) {
    const epochId = Number(k);
    if (Number.isInteger(epochId) && epochId > 0) {
      historicalEpochKeys[epochId] = fromBase64Url(v);
    }
  }

  return {
    raw: parsed,
    serverUrl: parsed.serverUrl,
    appBaseUrl: parsed.appBaseUrl,
    deviceLabel: parsed.deviceLabel,
    deviceSign: {
      did: parsed.deviceSign.did,
      publicKey: deviceSignPub,
      privateKey: deviceSignPriv,
    },
    deviceX25519: {
      publicKey: fromBase64Url(parsed.deviceX25519.publicKey),
      privateKey: fromBase64Url(parsed.deviceX25519.privateKey),
    },
    mode: parsed.mode,
    spaceDid: parsed.spaceDid,
    stewardDid: parsed.stewardDid,
    stewardX25519PubKey: fromBase64Url(parsed.stewardX25519PubKey),
    subdomain: parsed.subdomain,
    ...(billingAuthKey ? { billingAuthKey } : {}),
    rootManifestEncryptionKey: fromBase64Url(parsed.rootManifestEncryptionKey),
    ...(parsed.dropboxPrivateKey
      ? { dropboxPrivateKey: fromBase64Url(parsed.dropboxPrivateKey) }
      : {}),
    ...(parsed.capability ? { capability: parsed.capability } : {}),
    historicalEpochKeys,
    quotaBytes: parsed.quotaBytes,
    pairedAt: parsed.pairedAt,
  };
}

export async function saveNodeKeystore(
  dataDir: string,
  data: NodeKeystoreData,
  options: { passphrase?: string } = {},
): Promise<string> {
  const validated = NodeKeystoreSchema.parse(data);
  const payload: NodeKeystoreData | EncryptedNodeKeystoreData = options.passphrase
    ? encryptNodeKeystoreData(validated, options.passphrase)
    : validated;
  const resolvedDir = path.resolve(dataDir);
  await fs.mkdir(resolvedDir, { recursive: true, mode: 0o700 });
  const targetPath = getKeystorePath(resolvedDir);
  const tmpPath = `${targetPath}.${crypto.randomUUID().slice(0, 8)}.tmp`;

  const serialized = `${JSON.stringify(payload, null, 2)}\n`;
  try {
    await fs.writeFile(tmpPath, serialized, { mode: 0o600 });
    await fs.chmod(tmpPath, 0o600).catch(() => {});
    await fs.rename(tmpPath, targetPath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
  return targetPath;
}

export async function loadNodeKeystore(
  dataDir: string,
  options: { passphrase?: string } = {},
): Promise<LoadedNodeIdentity | null> {
  const targetPath = getKeystorePath(dataDir);
  let rawText: string;
  try {
    rawText = await fs.readFile(targetPath, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw err;
  }
  const parsed: unknown = JSON.parse(rawText);
  const encParsed = EncryptedNodeKeystoreSchema.safeParse(parsed);
  if (encParsed.success) {
    if (!options.passphrase) {
      throw new KeystorePassphraseRequiredError();
    }
    const decrypted = decryptNodeKeystoreData(encParsed.data, options.passphrase);
    return decodeNodeKeystore(decrypted);
  }
  return decodeNodeKeystore(NodeKeystoreSchema.parse(parsed));
}

export async function renameNodeKeystore(
  dataDir: string,
  newLabel: string,
  options: { passphrase?: string } = {},
): Promise<NodeKeystoreData> {
  const trimmed = newLabel.trim();
  if (!trimmed || trimmed.length > 120) {
    throw new Error('Device name must be between 1 and 120 characters.');
  }
  const loaded = await loadNodeKeystore(dataDir, options);
  if (!loaded) {
    throw new Error('Node is not paired yet.');
  }
  const updated: NodeKeystoreData = {
    ...loaded.raw,
    deviceLabel: trimmed,
  };
  await saveNodeKeystore(dataDir, updated, options);
  return updated;
}

export function deriveEd25519PublicKeyFromPrivate(privateKey: Uint8Array): Uint8Array {
  return ed25519KeyPairFromPrivateKey(privateKey).publicKey;
}

export function buildKeystoreFromPairing(options: {
  serverUrl: string;
  appBaseUrl: string;
  deviceLabel: string;
  deviceSign: Ed25519KeyPair;
  deviceX25519: X25519KeyPair;
  bundle: {
    mode: 'custodial' | 'sovereign-local';
    spaceDid: string;
    stewardDid: string;
    stewardX25519PubKey: string;
    subdomain: string | null;
    billingAuthPrivateKey?: string;
    rootManifestEncryptionKey: string;
    dropboxPrivateKey?: string;
    capability?: CapabilityToken;
    historicalEpochKeys: Record<string, string>;
  };
  quotaBytes?: number;
}): NodeKeystoreData {
  let billingAuthKey: NodeKeystoreData['billingAuthKey'];
  if (options.bundle.billingAuthPrivateKey) {
    const billingPriv = fromBase64Url(options.bundle.billingAuthPrivateKey);
    const billingPub = deriveEd25519PublicKeyFromPrivate(billingPriv);
    const billingDid = encodeEd25519DidKey(billingPub);
    billingAuthKey = {
      did: billingDid,
      publicKey: toBase64Url(billingPub),
      privateKey: options.bundle.billingAuthPrivateKey,
    };
  }

  return NodeKeystoreSchema.parse({
    version: 1,
    serverUrl: options.serverUrl.replace(/\/+$/, ''),
    appBaseUrl: options.appBaseUrl.replace(/\/+$/, ''),
    deviceLabel: options.deviceLabel,
    deviceSign: {
      did: options.deviceSign.did,
      publicKey: toBase64Url(options.deviceSign.publicKey),
      privateKey: toBase64Url(options.deviceSign.privateKey),
    },
    deviceX25519: {
      publicKey: toBase64Url(options.deviceX25519.publicKey),
      privateKey: toBase64Url(options.deviceX25519.privateKey),
    },
    mode: options.bundle.mode,
    spaceDid: options.bundle.spaceDid,
    stewardDid: options.bundle.stewardDid,
    stewardX25519PubKey: options.bundle.stewardX25519PubKey,
    subdomain: options.bundle.subdomain,
    ...(billingAuthKey ? { billingAuthKey } : {}),
    rootManifestEncryptionKey: options.bundle.rootManifestEncryptionKey,
    ...(options.bundle.dropboxPrivateKey
      ? { dropboxPrivateKey: options.bundle.dropboxPrivateKey }
      : {}),
    ...(options.bundle.capability ? { capability: options.bundle.capability } : {}),
    historicalEpochKeys: options.bundle.historicalEpochKeys,
    quotaBytes: options.quotaBytes ?? DEFAULT_NODE_QUOTA_BYTES,
    pairedAt: new Date().toISOString(),
  });
}
