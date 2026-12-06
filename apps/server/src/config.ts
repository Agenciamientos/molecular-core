import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import type { PlanTier } from '@molecular/protocol';

import { parseBackupKey } from './backup/crypto.js';

export interface S3Config {
  endpoint?: string;
  region: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle?: boolean;
  /** Optional canned ACL (e.g. 'public-read' for DigitalOcean Spaces public media buckets). */
  acl?: 'public-read' | 'private';
}

export interface MailerConfig {
  provider: 'resend';
  apiKey: string;
  from: string;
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

export interface AdminConfig {
  host: string;
  port: number;
  /** Shared bearer/login secret for the network-isolated Agency Admin server (>= 16 chars). */
  token: string;
  /** Idle/absolute lifetime of HTML dashboard HttpOnly session cookies in seconds. */
  sessionTtlSeconds: number;
}

export interface BackupConfig {
  /** 32-byte AES-256-GCM encryption key dedicated to cold snapshots (separate from vaultKek). */
  encryptionKey: Uint8Array;
  keyId: string;
  /** Key prefix inside S3/local backup storage (e.g. "backups/"). */
  prefix: string;
  /** Maximum number of encrypted snapshots retained after pruning (default 14). */
  retentionCount: number;
  /** Whether to include local `data/media/` files when S3 object storage is not used. */
  includeLocalMedia: boolean;
  /** Local filesystem backup directory when S3 backup storage is not configured. */
  localDir?: string;
  /** S3 / Backblaze B2 / Cloudflare R2 target for encrypted snapshots. */
  s3?: S3Config;
}

export interface ThemeSidecarConfig {
  /** Base loopback URL of the isolated theme renderer service (e.g. "http://127.0.0.1:4100"). */
  baseUrl: string;
  /** Optional shared secret sent in `X-Molecular-Sidecar-Token` on loopback requests. */
  authToken?: string;
  /** Hard per-request render timeout in milliseconds before falling back to built-in SSR (default 1500). */
  timeoutMs: number;
  /** Maximum HTML response size in bytes accepted from the sidecar (default 1 MB). */
  maxResponseBytes: number;
}

export interface ServerConfig {
  host: string;
  port: number;
  coreDomain: string;
  storefrontDomain: string;
  /** Canonical CNAME target instructed to Pro users for custom domain verification (defaults to storefrontDomain). */
  cnameTarget: string;
  publicBaseUrl: string;
  /** Optional Vault PWA base URL (defaults to http://localhost:5173 in dev mode, or publicBaseUrl). */
  appBaseUrl?: string;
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
  /** Number of days a Free account's requested clean vanity handle is soft-reserved before opening to others (default 30). */
  handleReservationDays: number;
  allowDevHostHeader: boolean;
  /** Enables local development convenience routes (/api/v1/dev/last-magic-link, /preview/:subdomain). Default false. */
  enableDevHelpers: boolean;
  /** Allow arbitrary binary encrypted-blob uploads (future paid/private app support). */
  allowEncryptedBlobUploads: boolean;
  /**
   * When `false` (default), `DiskPayloadDriver.get()` throws `PayloadIntegrityError` if an
   * on-disk payload file fails SHA-256 verification so disk corruption is surfaced loudly.
   *
   * Set to `true` (`MOLECULAR_SELF_HEAL_CORRUPT_PAYLOADS=true`) to treat corrupt payloads as
   * missing so clean peers can self-heal them on sync — note that enabling self-healing risks
   * masking underlying disk corruption and making diagnosis more confusing.
   */
  selfHealCorruptPayloads: boolean;
  /** Optional contact email displayed as a "Report abuse" footer link on public storefronts. */
  abuseContactEmail?: string;
  /**
   * Optional explicit allowlist of external app origins (e.g. "https://tasks.molpub.online")
   * permitted to connect to UCAN-authenticated `/ws/sync` and CORS endpoints.
   * When unset, any HTTPS origin presenting a valid cryptographic UCAN is accepted.
   */
  allowedAppOrigins?: string[];
  vapid?: VapidConfig;
  s3?: S3Config;
  mailer?: MailerConfig;
  botChallenge: BotChallengeConfig;
  /** Optional network-isolated Agency Admin listener (enabled only when configured). */
  admin?: AdminConfig;
  /** Optional encrypted cold-snapshot backup configuration (enabled when MOLECULAR_BACKUP_KEY is set). */
  backup?: BackupConfig;
  /** Optional loopback custom client theme sidecar renderer (ADR-006 Pattern A). */
  themeSidecar?: ThemeSidecarConfig;
}

export const DEFAULT_FREE_NVME_BYTES = 2 * 1024 * 1024; // 2 MB
export const DEFAULT_FREE_S3_BYTES = 10 * 1024 * 1024; // 10 MB
export const DEFAULT_MAX_RAW_MEDIA_BYTES = 5 * 1024 * 1024; // 5 MB raw input before WebP re-encode
export const DEFAULT_ADMIN_SESSION_TTL_SECONDS = 4 * 60 * 60; // 4 hours
export const MIN_ADMIN_TOKEN_LENGTH = 16;
export const DEFAULT_BACKUP_RETENTION_COUNT = 14;
export const DEFAULT_HANDLE_RESERVATION_DAYS = 30;
export const DEFAULT_THEME_SIDECAR_TIMEOUT_MS = 1500;
export const DEFAULT_THEME_SIDECAR_MAX_BYTES = 1024 * 1024; // 1 MB

export const PLAN_TIER_PRESETS: Record<
  PlanTier,
  { nvmeLimitBytes: number; s3LimitBytes: number; maxSpaces: number }
> = {
  free: {
    nvmeLimitBytes: DEFAULT_FREE_NVME_BYTES,
    s3LimitBytes: DEFAULT_FREE_S3_BYTES,
    maxSpaces: 3,
  },
  starter: {
    nvmeLimitBytes: 25 * 1024 * 1024, // 25 MB
    s3LimitBytes: 250 * 1024 * 1024, // 250 MB
    maxSpaces: 10,
  },
  pro: {
    nvmeLimitBytes: 100 * 1024 * 1024, // 100 MB
    s3LimitBytes: 2 * 1024 * 1024 * 1024, // 2 GB
    maxSpaces: 50,
  },
};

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
  const cnameTarget = (overrides.cnameTarget ?? storefrontDomain)
    .trim()
    .toLowerCase()
    .replace(/\.+$/, '');
  const port = overrides.port ?? 3000;
  const host = overrides.host ?? '127.0.0.1';

  let admin: AdminConfig | undefined;
  if (overrides.admin) {
    const token = overrides.admin.token.trim();
    if (token.length < MIN_ADMIN_TOKEN_LENGTH) {
      throw new Error(
        `Admin token must be at least ${MIN_ADMIN_TOKEN_LENGTH} characters long.`,
      );
    }
    admin = {
      host: overrides.admin.host || '127.0.0.1',
      port: overrides.admin.port ?? 3001,
      token,
      sessionTtlSeconds:
        overrides.admin.sessionTtlSeconds ?? DEFAULT_ADMIN_SESSION_TTL_SECONDS,
    };
  }

  return {
    host,
    port,
    coreDomain,
    storefrontDomain,
    cnameTarget,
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
    handleReservationDays: overrides.handleReservationDays ?? DEFAULT_HANDLE_RESERVATION_DAYS,
    allowDevHostHeader: overrides.allowDevHostHeader ?? false,
    enableDevHelpers: overrides.enableDevHelpers ?? false,
    allowEncryptedBlobUploads: overrides.allowEncryptedBlobUploads ?? false,
    selfHealCorruptPayloads: overrides.selfHealCorruptPayloads ?? false,
    abuseContactEmail: overrides.abuseContactEmail?.trim() || undefined,
    vapid: overrides.vapid,
    s3: overrides.s3,
    mailer: overrides.mailer,
    botChallenge: overrides.botChallenge ?? {
      mode: 'pow',
      powDifficulty: 14,
    },
    admin,
    backup: overrides.backup,
    themeSidecar: overrides.themeSidecar,
  };
}

export function loadBackupConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  fallbackS3?: S3Config,
): BackupConfig | undefined {
  const rawKey = env.MOLECULAR_BACKUP_KEY?.trim();
  if (!rawKey) {
    return undefined;
  }

  const encryptionKey = parseBackupKey(rawKey);
  const dedicatedS3 =
    env.MOLECULAR_BACKUP_S3_BUCKET &&
    env.MOLECULAR_BACKUP_S3_ACCESS_KEY_ID &&
    env.MOLECULAR_BACKUP_S3_SECRET_ACCESS_KEY
      ? {
          endpoint: env.MOLECULAR_BACKUP_S3_ENDPOINT,
          region: env.MOLECULAR_BACKUP_S3_REGION ?? 'auto',
          bucket: env.MOLECULAR_BACKUP_S3_BUCKET,
          accessKeyId: env.MOLECULAR_BACKUP_S3_ACCESS_KEY_ID,
          secretAccessKey: env.MOLECULAR_BACKUP_S3_SECRET_ACCESS_KEY,
          forcePathStyle: env.MOLECULAR_BACKUP_S3_FORCE_PATH_STYLE === 'true',
        }
      : undefined;

  const s3 = dedicatedS3 ?? fallbackS3;
  const rawPrefix = (env.MOLECULAR_BACKUP_PREFIX ?? 'backups/').replace(/^\/+/, '');
  const prefix = rawPrefix.endsWith('/') || rawPrefix === '' ? rawPrefix : `${rawPrefix}/`;

  const parsedRetention = env.MOLECULAR_BACKUP_RETENTION_COUNT
    ? Number.parseInt(env.MOLECULAR_BACKUP_RETENTION_COUNT, 10)
    : DEFAULT_BACKUP_RETENTION_COUNT;
  const retentionCount =
    Number.isFinite(parsedRetention) && parsedRetention >= 1
      ? parsedRetention
      : DEFAULT_BACKUP_RETENTION_COUNT;

  const dataDir = env.MOLECULAR_DATA_DIR
    ? path.resolve(env.MOLECULAR_DATA_DIR)
    : path.resolve(process.cwd(), 'data');

  const includeLocalMedia =
    env.MOLECULAR_BACKUP_INCLUDE_LOCAL_MEDIA !== undefined
      ? env.MOLECULAR_BACKUP_INCLUDE_LOCAL_MEDIA === 'true'
      : !fallbackS3;

  return {
    encryptionKey,
    keyId: env.MOLECULAR_BACKUP_KEY_ID?.trim() || 'backup-v1',
    prefix,
    retentionCount,
    includeLocalMedia,
    localDir: s3
      ? undefined
      : env.MOLECULAR_BACKUP_DIR
        ? path.resolve(env.MOLECULAR_BACKUP_DIR)
        : path.join(dataDir, 'backups'),
    s3,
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

  const s3AclRaw = env.MOLECULAR_S3_ACL?.trim();
  const s3Acl: S3Config['acl'] =
    s3AclRaw === 'public-read' || s3AclRaw === 'private' ? s3AclRaw : undefined;

  const s3 =
    env.MOLECULAR_S3_BUCKET && env.MOLECULAR_S3_ACCESS_KEY_ID && env.MOLECULAR_S3_SECRET_ACCESS_KEY
      ? {
          endpoint: env.MOLECULAR_S3_ENDPOINT,
          region: env.MOLECULAR_S3_REGION ?? 'auto',
          bucket: env.MOLECULAR_S3_BUCKET,
          accessKeyId: env.MOLECULAR_S3_ACCESS_KEY_ID,
          secretAccessKey: env.MOLECULAR_S3_SECRET_ACCESS_KEY,
          forcePathStyle: env.MOLECULAR_S3_FORCE_PATH_STYLE === 'true',
          ...(s3Acl ? { acl: s3Acl } : {}),
        }
      : undefined;

  const mailer: MailerConfig | undefined =
    env.MOLECULAR_RESEND_API_KEY?.trim() && env.MOLECULAR_MAIL_FROM?.trim()
      ? {
          provider: 'resend',
          apiKey: env.MOLECULAR_RESEND_API_KEY.trim(),
          from: env.MOLECULAR_MAIL_FROM.trim(),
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

  const adminToken = env.MOLECULAR_ADMIN_TOKEN?.trim();
  const admin: AdminConfig | undefined = adminToken
    ? {
        host: env.MOLECULAR_ADMIN_HOST ?? '127.0.0.1',
        port: env.MOLECULAR_ADMIN_PORT ? Number.parseInt(env.MOLECULAR_ADMIN_PORT, 10) : 3001,
        token: adminToken,
        sessionTtlSeconds: env.MOLECULAR_ADMIN_SESSION_TTL_SECONDS
          ? Number.parseInt(env.MOLECULAR_ADMIN_SESSION_TTL_SECONDS, 10)
          : DEFAULT_ADMIN_SESSION_TTL_SECONDS,
      }
    : undefined;

  const backup = loadBackupConfigFromEnv(env, s3);
  const port = env.PORT ? Number.parseInt(env.PORT, 10) : 3000;
  const publicBaseUrl =
    env.MOLECULAR_PUBLIC_BASE_URL ?? (enableDevHelpers ? `http://127.0.0.1:${port}` : undefined);
  const appBaseUrl =
    env.MOLECULAR_APP_BASE_URL?.trim() || (enableDevHelpers ? 'http://localhost:5173' : undefined);
  const cdnBaseUrl =
    env.MOLECULAR_CDN_BASE_URL ??
    (enableDevHelpers && !s3 && publicBaseUrl
      ? `${publicBaseUrl.replace(/\/+$/, '')}/media`
      : undefined);

  const parsedReservationDays = env.MOLECULAR_HANDLE_RESERVATION_DAYS
    ? Number.parseFloat(env.MOLECULAR_HANDLE_RESERVATION_DAYS)
    : DEFAULT_HANDLE_RESERVATION_DAYS;
  const handleReservationDays =
    Number.isFinite(parsedReservationDays) && parsedReservationDays >= 0
      ? parsedReservationDays
      : DEFAULT_HANDLE_RESERVATION_DAYS;

  const abuseEmailRaw = env.MOLECULAR_ABUSE_EMAIL?.trim();
  const abuseContactEmail =
    abuseEmailRaw && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(abuseEmailRaw) ? abuseEmailRaw : undefined;

  const allowedAppOriginsRaw = env.MOLECULAR_ALLOWED_APP_ORIGINS?.trim();
  const allowedAppOrigins = allowedAppOriginsRaw
    ? allowedAppOriginsRaw
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter((s) => s.length > 0)
    : undefined;

  const sidecarUrlRaw = env.MOLECULAR_THEME_SIDECAR_URL?.trim();
  let themeSidecar: ThemeSidecarConfig | undefined;
  if (sidecarUrlRaw) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(sidecarUrlRaw);
    } catch {
      throw new Error(`Invalid MOLECULAR_THEME_SIDECAR_URL: ${sidecarUrlRaw}`);
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error('MOLECULAR_THEME_SIDECAR_URL must use http:// or https://.');
    }
    const parsedTimeout = env.MOLECULAR_THEME_SIDECAR_TIMEOUT_MS
      ? Number.parseInt(env.MOLECULAR_THEME_SIDECAR_TIMEOUT_MS, 10)
      : DEFAULT_THEME_SIDECAR_TIMEOUT_MS;
    const parsedMaxBytes = env.MOLECULAR_THEME_SIDECAR_MAX_BYTES
      ? Number.parseInt(env.MOLECULAR_THEME_SIDECAR_MAX_BYTES, 10)
      : DEFAULT_THEME_SIDECAR_MAX_BYTES;
    themeSidecar = {
      baseUrl: parsedUrl.toString().replace(/\/+$/, ''),
      authToken: env.MOLECULAR_THEME_SIDECAR_TOKEN?.trim() || undefined,
      timeoutMs:
        Number.isFinite(parsedTimeout) && parsedTimeout >= 100
          ? parsedTimeout
          : DEFAULT_THEME_SIDECAR_TIMEOUT_MS,
      maxResponseBytes:
        Number.isFinite(parsedMaxBytes) && parsedMaxBytes >= 4096
          ? parsedMaxBytes
          : DEFAULT_THEME_SIDECAR_MAX_BYTES,
    };
  }

  return createServerConfig({
    host: env.HOST ?? '0.0.0.0',
    port,
    coreDomain: env.MOLECULAR_CORE_DOMAIN ?? 'app.localhost',
    storefrontDomain: env.MOLECULAR_STOREFRONT_DOMAIN ?? 'sites.localhost',
    cnameTarget: env.MOLECULAR_CNAME_TARGET?.trim() || undefined,
    publicBaseUrl,
    appBaseUrl,
    cdnBaseUrl,
    dataDir,
    vaultKek,
    vaultKeyId: env.MOLECULAR_VAULT_KEY_ID ?? 'kek-v1',
    handleReservationDays,
    abuseContactEmail,
    allowedAppOrigins,
    allowDevHostHeader: env.MOLECULAR_ALLOW_DEV_HOST_HEADER === 'true' || enableDevHelpers,
    enableDevHelpers,
    allowEncryptedBlobUploads: env.MOLECULAR_ALLOW_ENCRYPTED_BLOB_UPLOADS === 'true',
    selfHealCorruptPayloads: env.MOLECULAR_SELF_HEAL_CORRUPT_PAYLOADS === 'true',
    vapid,
    s3,
    mailer,
    botChallenge: {
      mode: botMode,
      powDifficulty: env.MOLECULAR_POW_DIFFICULTY
        ? Number.parseInt(env.MOLECULAR_POW_DIFFICULTY, 10)
        : 14,
      turnstileSecretKey: env.MOLECULAR_TURNSTILE_SECRET_KEY,
      turnstileSiteKey: env.MOLECULAR_TURNSTILE_SITE_KEY,
    },
    admin,
    backup,
    themeSidecar,
  });
}
