import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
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
  billingAuthKey: z.object({
    did: DidKeySchema,
    publicKey: z.string().min(1),
    privateKey: z.string().min(1),
  }),
  rootManifestEncryptionKey: z.string().min(1),
  dropboxPrivateKey: z.string().min(1),
  historicalEpochKeys: z.record(z.string(), z.string().min(1)),
  quotaBytes: z.number().int().positive().default(DEFAULT_NODE_QUOTA_BYTES),
  pairedAt: z.string().datetime(),
});
export type NodeKeystoreData = z.infer<typeof NodeKeystoreSchema>;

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
  billingAuthKey: Ed25519KeyPair;
  rootManifestEncryptionKey: Uint8Array;
  dropboxPrivateKey: Uint8Array;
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

  const billingPub = fromBase64Url(parsed.billingAuthKey.publicKey);
  const billingPriv = fromBase64Url(parsed.billingAuthKey.privateKey);
  if (encodeEd25519DidKey(billingPub) !== parsed.billingAuthKey.did) {
    throw new Error('Keystore billingAuthKey.did does not match billingAuthKey.publicKey.');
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
    billingAuthKey: {
      did: parsed.billingAuthKey.did,
      publicKey: billingPub,
      privateKey: billingPriv,
    },
    rootManifestEncryptionKey: fromBase64Url(parsed.rootManifestEncryptionKey),
    dropboxPrivateKey: fromBase64Url(parsed.dropboxPrivateKey),
    historicalEpochKeys,
    quotaBytes: parsed.quotaBytes,
    pairedAt: parsed.pairedAt,
  };
}

export async function saveNodeKeystore(
  dataDir: string,
  data: NodeKeystoreData,
): Promise<string> {
  const validated = NodeKeystoreSchema.parse(data);
  const resolvedDir = path.resolve(dataDir);
  await fs.mkdir(resolvedDir, { recursive: true, mode: 0o700 });
  const targetPath = getKeystorePath(resolvedDir);
  const tmpPath = `${targetPath}.${crypto.randomUUID().slice(0, 8)}.tmp`;

  const serialized = `${JSON.stringify(validated, null, 2)}\n`;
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

export async function loadNodeKeystore(dataDir: string): Promise<LoadedNodeIdentity | null> {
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
  return decodeNodeKeystore(NodeKeystoreSchema.parse(parsed));
}

export async function renameNodeKeystore(
  dataDir: string,
  newLabel: string,
): Promise<NodeKeystoreData> {
  const trimmed = newLabel.trim();
  if (!trimmed || trimmed.length > 120) {
    throw new Error('Device name must be between 1 and 120 characters.');
  }
  const targetPath = getKeystorePath(dataDir);
  const rawText = await fs.readFile(targetPath, 'utf8');
  const existing = NodeKeystoreSchema.parse(JSON.parse(rawText) as unknown);
  const updated: NodeKeystoreData = {
    ...existing,
    deviceLabel: trimmed,
  };
  await saveNodeKeystore(dataDir, updated);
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
    billingAuthPrivateKey: string;
    rootManifestEncryptionKey: string;
    dropboxPrivateKey: string;
    historicalEpochKeys: Record<string, string>;
  };
  quotaBytes?: number;
}): NodeKeystoreData {
  const billingPriv = fromBase64Url(options.bundle.billingAuthPrivateKey);
  const billingPub = deriveEd25519PublicKeyFromPrivate(billingPriv);
  const billingDid = encodeEd25519DidKey(billingPub);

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
    billingAuthKey: {
      did: billingDid,
      publicKey: toBase64Url(billingPub),
      privateKey: options.bundle.billingAuthPrivateKey,
    },
    rootManifestEncryptionKey: options.bundle.rootManifestEncryptionKey,
    dropboxPrivateKey: options.bundle.dropboxPrivateKey,
    historicalEpochKeys: options.bundle.historicalEpochKeys,
    quotaBytes: options.quotaBytes ?? DEFAULT_NODE_QUOTA_BYTES,
    pairedAt: new Date().toISOString(),
  });
}
