import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface S3Config {
  endpoint?: string;
  region: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle?: boolean;
}

export interface VapidConfig {
  subject: string;
  publicKey: string;
  privateKey: string;
}

export interface BotChallengeConfig {
  mode: 'none' | 'pow' | 'turnstile';
  powDifficulty: number;
  turnstileSecretKey?: string;
  turnstileSiteKey?: string;
}

export interface ServerConfig {
  host: string;
  port: number;
  coreDomain: string;
  storefrontDomain: string;
  publicBaseUrl: string;
  cdnBaseUrl: string;
  dataDir: string;
  controlDbPath: string;
  willowDbPath: string;
  /** 32-byte server Master Key (KEK) for custodial vault envelope encryption & grant HMACs. */
  vaultKek: Uint8Array;
  vaultKeyId: string;
  defaultFreeNvmeBytes: number;
  defaultFreeS3Bytes: number;
  maxRawMediaUploadBytes: number;
  dropboxTtlDays: number;
  maxPendingDropBoxPerSpace: number;
  sessionTtlSeconds: number;
  allowDevHostHeader: boolean;
  /** Enables local development convenience routes (/api/v1/dev/last-magic-link, /preview/:subdomain). Default false. */
  enableDevHelpers: boolean;
  /** Allow arbitrary binary encrypted-blob uploads (future paid/private app support). */
  allowEncryptedBlobUploads: boolean;
  vapid?: VapidConfig;
  s3?: S3Config;
  botChallenge: BotChallengeConfig;
}

export const DEFAULT_FREE_NVME_BYTES = 2 * 1024 * 1024; // 2 MB
export const DEFAULT_FREE_S3_BYTES = 10 * 1024 * 1024; // 10 MB
export const DEFAULT_MAX_RAW_MEDIA_BYTES = 5 * 1024 * 1024; // 5 MB raw input before WebP re-encode

function parseKek(raw: string): Uint8Array {
  const buf = Buffer.from(raw.trim(), 'base64url');
  if (buf.length === 32) {
    return new Uint8Array(buf);
  }
  const hexBuf = Buffer.from(raw.trim(), 'hex');
  if (hexBuf.length === 32) {
    return new Uint8Array(hexBuf);
  }
  throw new Error('MOLECULAR_VAULT_KEK must be a 32-byte base64url or 64-char hex string.');
}

function loadOrCreateDevKek(dataDir: string): Uint8Array {
  const keyPath = path.join(dataDir, '.dev-vault-kek');
  try {
    const existing = fs.readFileSync(keyPath, 'utf8').trim();
    return parseKek(existing);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const generated = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, generated.toString('base64url'), { mode: 0o600 });
  return new Uint8Array(generated);
}

export function createServerConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  const dataDir = overrides.dataDir ?? path.resolve(process.cwd(), 'data');
  const coreDomain = (overrides.coreDomain ?? 'app.localhost').toLowerCase();
  const storefrontDomain = (overrides.storefrontDomain ?? 'sites.localhost').toLowerCase();
  const port = overrides.port ?? 3000;
  const host = overrides.host ?? '127.0.0.1';

  return {
    host,
    port,
    coreDomain,
    storefrontDomain,
    publicBaseUrl: overrides.publicBaseUrl ?? `http://${coreDomain}:${port}`,
    cdnBaseUrl: overrides.cdnBaseUrl ?? `https://cdn.${storefrontDomain}`,
    dataDir,
    controlDbPath: overrides.controlDbPath ?? path.join(dataDir, 'control-plane.sqlite'),
    willowDbPath: overrides.willowDbPath ?? path.join(dataDir, 'willow.sqlite'),
    vaultKek: overrides.vaultKek ?? crypto.randomBytes(32),
    vaultKeyId: overrides.vaultKeyId ?? 'kek-v1',
    defaultFreeNvmeBytes: overrides.defaultFreeNvmeBytes ?? DEFAULT_FREE_NVME_BYTES,
    defaultFreeS3Bytes: overrides.defaultFreeS3Bytes ?? DEFAULT_FREE_S3_BYTES,
    maxRawMediaUploadBytes: overrides.maxRawMediaUploadBytes ?? DEFAULT_MAX_RAW_MEDIA_BYTES,
    dropboxTtlDays: overrides.dropboxTtlDays ?? 14,
    maxPendingDropBoxPerSpace: overrides.maxPendingDropBoxPerSpace ?? 200,
    sessionTtlSeconds: overrides.sessionTtlSeconds ?? 60 * 60 * 24 * 7,
    allowDevHostHeader: overrides.allowDevHostHeader ?? false,
    enableDevHelpers: overrides.enableDevHelpers ?? false,
    allowEncryptedBlobUploads: overrides.allowEncryptedBlobUploads ?? false,
    vapid: overrides.vapid,
    s3: overrides.s3,
    botChallenge: overrides.botChallenge ?? {
      mode: 'pow',
      powDifficulty: 14,
    },
  };
}

export function loadServerConfigFromEnv(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const dataDir = env.MOLECULAR_DATA_DIR
    ? path.resolve(env.MOLECULAR_DATA_DIR)
    : path.resolve(process.cwd(), 'data');

  const botModeRaw = env.MOLECULAR_BOT_CHALLENGE_MODE ?? 'pow';
  const botMode: BotChallengeConfig['mode'] =
    botModeRaw === 'none' || botModeRaw === 'turnstile' || botModeRaw === 'pow'
      ? botModeRaw
      : 'pow';

  const vapid =
    env.MOLECULAR_VAPID_PUBLIC_KEY && env.MOLECULAR_VAPID_PRIVATE_KEY
      ? {
          subject: env.MOLECULAR_VAPID_SUBJECT ?? 'mailto:admin@molecular.local',
          publicKey: env.MOLECULAR_VAPID_PUBLIC_KEY,
          privateKey: env.MOLECULAR_VAPID_PRIVATE_KEY,
        }
      : undefined;

  const s3 =
    env.MOLECULAR_S3_BUCKET && env.MOLECULAR_S3_ACCESS_KEY_ID && env.MOLECULAR_S3_SECRET_ACCESS_KEY
      ? {
          endpoint: env.MOLECULAR_S3_ENDPOINT,
          region: env.MOLECULAR_S3_REGION ?? 'auto',
          bucket: env.MOLECULAR_S3_BUCKET,
          accessKeyId: env.MOLECULAR_S3_ACCESS_KEY_ID,
          secretAccessKey: env.MOLECULAR_S3_SECRET_ACCESS_KEY,
          forcePathStyle: env.MOLECULAR_S3_FORCE_PATH_STYLE === 'true',
        }
      : undefined;

  const enableDevHelpers = env.MOLECULAR_DEV_MODE === 'true';
  let vaultKek: Uint8Array;
  if (env.MOLECULAR_VAULT_KEK) {
    vaultKek = parseKek(env.MOLECULAR_VAULT_KEK);
  } else if (enableDevHelpers) {
    vaultKek = loadOrCreateDevKek(dataDir);
  } else {
    throw new Error(
      'MOLECULAR_VAULT_KEK is required in production (32-byte base64url or hex). Set MOLECULAR_DEV_MODE=true for local development.',
    );
  }

  return createServerConfig({
    host: env.HOST ?? '0.0.0.0',
    port: env.PORT ? Number.parseInt(env.PORT, 10) : 3000,
    coreDomain: env.MOLECULAR_CORE_DOMAIN ?? 'app.localhost',
    storefrontDomain: env.MOLECULAR_STOREFRONT_DOMAIN ?? 'sites.localhost',
    publicBaseUrl: env.MOLECULAR_PUBLIC_BASE_URL,
    cdnBaseUrl: env.MOLECULAR_CDN_BASE_URL,
    dataDir,
    vaultKek,
    vaultKeyId: env.MOLECULAR_VAULT_KEY_ID ?? 'kek-v1',
    allowDevHostHeader: env.MOLECULAR_ALLOW_DEV_HOST_HEADER === 'true' || enableDevHelpers,
    enableDevHelpers,
    allowEncryptedBlobUploads: env.MOLECULAR_ALLOW_ENCRYPTED_BLOB_UPLOADS === 'true',
    vapid,
    s3,
    botChallenge: {
      mode: botMode,
      powDifficulty: env.MOLECULAR_POW_DIFFICULTY
        ? Number.parseInt(env.MOLECULAR_POW_DIFFICULTY, 10)
        : 14,
      turnstileSecretKey: env.MOLECULAR_TURNSTILE_SECRET_KEY,
      turnstileSiteKey: env.MOLECULAR_TURNSTILE_SITE_KEY,
    },
  });
}
