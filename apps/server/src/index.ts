export {
  envelopeDecrypt,
  envelopeEncrypt,
  type EnvelopeEncryptedBlob,
  randomOpaqueToken,
  sha256Hex,
  signUploadGrantToken,
  timingSafeEqualString,
  verifyUploadGrantToken,
} from './auth/crypto.js';
export { ResendMailer, type ResendMailerOptions } from './auth/resend-mailer.js';
export {
  type AuthenticatedContext,
  AuthService,
  type MagicLinkMessage,
  type Mailer,
  MemoryMailer,
} from './auth/service.js';
export {
  decryptSnapshotEnvelope,
  encryptSnapshotEnvelope,
  isAllowedSnapshotRelativePath,
  packSnapshotBundle,
  parseBackupKey,
  type SnapshotBundleFile,
  type SnapshotManifest,
  type SnapshotManifestFile,
  unpackSnapshotBundle,
} from './backup/crypto.js';
export {
  type BackupCreateResult,
  type BackupRestoreResult,
  BackupService,
  type BackupVerifyResult,
  createBackupStorageFromConfig,
  createOfflineEncryptedSnapshot,
  restoreEncryptedSnapshot,
  verifyEncryptedSnapshotBytes,
} from './backup/service.js';
export {
  type BackupStorageAdapter,
  LocalDiskBackupStorageAdapter,
  MemoryBackupStorageAdapter,
  S3BackupStorageAdapter,
  type StoredBackupObject,
} from './backup/storage.js';
export {
  buildCustomDomainDnsInstructions,
  createNodeDnsResolver,
  CUSTOM_DOMAIN_TXT_PREFIX,
  CUSTOM_DOMAIN_TXT_VALUE_PREFIX,
  type CustomDomainDnsResolver,
  type CustomDomainVerificationResult,
  generateCustomDomainVerificationToken,
  normalizeAndValidateCustomDomain,
  verifyCustomDomainDns,
} from './handles/custom-domain-verifier.js';
export { HandleRegistrySigner, RESERVED_SUBDOMAINS } from './handles/registry-signer.js';
export {
  type AdminConfig,
  type BackupConfig,
  type BotChallengeConfig,
  createServerConfig,
  DEFAULT_ADMIN_SESSION_TTL_SECONDS,
  DEFAULT_BACKUP_RETENTION_COUNT,
  DEFAULT_FREE_NVME_BYTES,
  DEFAULT_FREE_S3_BYTES,
  DEFAULT_HANDLE_RESERVATION_DAYS,
  DEFAULT_MAX_RAW_MEDIA_BYTES,
  loadBackupConfigFromEnv,
  loadServerConfigFromEnv,
  type MailerConfig,
  MIN_ADMIN_TOKEN_LENGTH,
  PLAN_TIER_PRESETS,
  type S3Config,
  type ServerConfig,
  type ThemeSidecarConfig,
  type VapidConfig,
} from './config.js';
export {
  type AccountRow,
  type AdminAuditLogRow,
  type BlocklistKind,
  type BlocklistRow,
  ControlPlaneDb,
  type CustodialVaultRow,
  type InboxBufferRow,
  type MediaAssetRow,
  type MediaUploadGrantRow,
  type PlanVoucherRow,
  type PlanVoucherStatus,
  type PostCommentRow,
  type PostCommentStatus,
  type PushSubscriptionRow,
  type ServerStats,
  type SessionRow,
  type SpaceRow,
} from './db/control-plane.js';
export { generateVoucherCode, hashVoucherCode } from './db/vouchers.js';
export {
  type BotChallengeVerificationInput,
  type BotChallengeVerifier,
  createBotChallengeVerifier,
} from './dropbox/bot-challenge.js';
export {
  dispatchDropBoxWakeAlerts,
  MemoryPushSender,
  type PushSender,
  type WakePushNotification,
  WebPushSender,
} from './dropbox/push.js';
export {
  LocalDiskObjectStorageAdapter,
  MemoryObjectStorageAdapter,
  type ObjectStorageAdapter,
  S3ObjectStorageAdapter,
} from './media/object-storage.js';
export {
  ALLOWED_PUBLIC_IMAGE_MIME_TYPES,
  type ProcessedMediaAsset,
  processMediaUpload,
} from './media/processor.js';
export {
  type MolecularServerContext,
  type MolecularServerPlugin,
  type MolecularServerPluginHooks,
} from './plugins.js';
export {
  buildPaidSubdomainRedirectUrl,
  isCustomDomainActiveForSpace,
  isPaidSubdomainEligible,
  isStorefrontRootHost,
  loadValidatedSiteByHandle,
  loadValidatedSiteForHost,
  registerDiscoveryRoutes,
  resolveSpaceRecordByHandleOrAlias,
  resolveStorefrontSpace,
} from './routes/discovery.js';
export {
  assertCoreHost,
  extractBearerToken,
  type HostContext,
  resolveHostContext,
  sendZodError,
} from './routes/helpers.js';
export type { SyncWsController } from './routes/sync-ws.js';
export {
  createMolecularServer,
  type CreateMolecularServerOptions,
  type MolecularServerInstance,
} from './server.js';
export { DiskPayloadDriver } from './storage/disk-payload-driver.js';
export {
  type IngestArchiveResult,
  SpaceStoreManager,
} from './storage/space-store-manager.js';
export {
  decodeKvKey,
  encodeKvKey,
  initWillowKvSchema,
  SqliteKvDriver,
} from './storage/sqlite-kv-driver.js';
