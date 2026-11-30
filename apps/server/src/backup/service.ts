import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import type { BackupConfig } from '../config.js';
import type { ControlPlaneDb } from '../db/control-plane.js';
import { openSqliteDatabase, vacuumSqliteInto } from '../db/sqlite.js';
import type { SpaceStoreManager } from '../storage/space-store-manager.js';
import {
  decryptSnapshotEnvelope,
  encryptSnapshotEnvelope,
  isAllowedSnapshotRelativePath,
  packSnapshotBundle,
  type SnapshotBundleFile,
  type SnapshotManifest,
  unpackSnapshotBundle,
} from './crypto.js';
import {
  type BackupStorageAdapter,
  LocalDiskBackupStorageAdapter,
  S3BackupStorageAdapter,
  type StoredBackupObject,
} from './storage.js';

export interface BackupCreateResult {
  key: string;
  keyId: string;
  createdAt: string;
  fileCount: number;
  logicalBytes: number;
  encryptedBytes: number;
  includesLocalMedia: boolean;
  prunedKeys: string[];
}

export interface BackupVerifyResult {
  key: string;
  keyId: string;
  createdAt: string;
  serverVersion: string;
  fileCount: number;
  logicalBytes: number;
  encryptedBytes: number;
  includesLocalMedia: boolean;
}

export interface BackupRestoreResult {
  keyId: string;
  createdAt: string;
  targetDataDir: string;
  restoredFileCount: number;
  includesLocalMedia: boolean;
  manifest: SnapshotManifest;
}

export function createBackupStorageFromConfig(config: BackupConfig): BackupStorageAdapter {
  if (config.s3) {
    return new S3BackupStorageAdapter(config.s3);
  }
  if (config.localDir) {
    return new LocalDiskBackupStorageAdapter(config.localDir);
  }
  throw new Error('BackupConfig requires either s3 or localDir storage.');
}

function buildSnapshotKey(prefix: string, createdAtIso: string): string {
  const stamp = createdAtIso.replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  const suffix = crypto.randomBytes(4).toString('hex');
  return `${prefix}molecular-snapshot-${stamp}-${suffix}.molbak.enc`;
}

async function collectDirectoryFiles(
  rootDir: string,
  relativePrefix: 'payloads' | 'media',
): Promise<SnapshotBundleFile[]> {
  const files: SnapshotBundleFile[] = [];
  const baseDir = path.join(rootDir, relativePrefix);

  const walk = async (dir: string): Promise<void> => {
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return;
      }
      throw err;
    }

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await walk(fullPath);
      } else if (entry.isFile()) {
        const rel = path.relative(rootDir, fullPath).split(path.sep).join('/');
        if (isAllowedSnapshotRelativePath(rel)) {
          const buf = await fs.readFile(fullPath);
          files.push({
            relativePath: rel,
            bytes: new Uint8Array(buf),
          });
        }
      }
    }
  };

  await walk(baseDir);
  return files;
}

async function buildAndUploadSnapshot(options: {
  dataDir: string;
  backupConfig: BackupConfig;
  storage: BackupStorageAdapter;
  snapshotControlDb: (destPath: string) => void;
  snapshotWillowDb: (destPath: string) => void;
  prune: boolean;
}): Promise<BackupCreateResult> {
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-snap-'));
  try {
    const controlSnapPath = path.join(tempDir, 'control-plane.sqlite');
    const willowSnapPath = path.join(tempDir, 'willow.sqlite');

    options.snapshotControlDb(controlSnapPath);
    options.snapshotWillowDb(willowSnapPath);

    const files: SnapshotBundleFile[] = [
      {
        relativePath: 'control-plane.sqlite',
        bytes: new Uint8Array(await fs.readFile(controlSnapPath)),
      },
      {
        relativePath: 'willow.sqlite',
        bytes: new Uint8Array(await fs.readFile(willowSnapPath)),
      },
      ...(await collectDirectoryFiles(options.dataDir, 'payloads')),
    ];

    if (options.backupConfig.includeLocalMedia) {
      files.push(...(await collectDirectoryFiles(options.dataDir, 'media')));
    }

    const createdAt = new Date().toISOString();
    const { manifest, bundleBytes } = packSnapshotBundle({
      files,
      createdAt,
      includesLocalMedia: options.backupConfig.includeLocalMedia,
    });

    const encrypted = encryptSnapshotEnvelope(
      bundleBytes,
      options.backupConfig.encryptionKey,
      options.backupConfig.keyId,
    );

    const key = buildSnapshotKey(options.backupConfig.prefix, createdAt);
    await options.storage.putBackup(key, encrypted);

    const prunedKeys: string[] = [];
    if (options.prune && options.backupConfig.retentionCount >= 1) {
      const all = await options.storage.listBackups(options.backupConfig.prefix);
      const stale = all.slice(options.backupConfig.retentionCount);
      for (const item of stale) {
        await options.storage.deleteBackup(item.key);
        prunedKeys.push(item.key);
      }
    }

    const logicalBytes = manifest.files.reduce((sum, f) => sum + f.sizeBytes, 0);
    return {
      key,
      keyId: options.backupConfig.keyId,
      createdAt,
      fileCount: manifest.files.length,
      logicalBytes,
      encryptedBytes: encrypted.byteLength,
      includesLocalMedia: manifest.includesLocalMedia,
      prunedKeys,
    };
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
}

/**
 * Verifies an encrypted snapshot payload (GCM authentication + gzip + manifest + per-file SHA-256)
 * without writing anything to disk.
 */
export function verifyEncryptedSnapshotBytes(
  encryptedBytes: Uint8Array,
  encryptionKey: Uint8Array,
): {
  keyId: string;
  manifest: SnapshotManifest;
  files: SnapshotBundleFile[];
} {
  const { keyId, bundleBytes } = decryptSnapshotEnvelope(encryptedBytes, encryptionKey);
  const { manifest, files } = unpackSnapshotBundle(bundleBytes);
  return { keyId, manifest, files };
}

/**
 * Decrypts, verifies every checksum, clears stale SQLite WAL/SHM sidecars, and restores
 * a cold snapshot into `targetDataDir`. Always run while the server is stopped (or into
 * a fresh staging directory before swapping).
 */
export async function restoreEncryptedSnapshot(options: {
  encryptedBytes: Uint8Array;
  encryptionKey: Uint8Array;
  targetDataDir: string;
  force?: boolean;
}): Promise<BackupRestoreResult> {
  // 1. Decrypt and verify ALL checksums BEFORE touching targetDataDir
  const { keyId, manifest, files } = verifyEncryptedSnapshotBytes(
    options.encryptedBytes,
    options.encryptionKey,
  );

  const targetRoot = path.resolve(options.targetDataDir);
  await fs.mkdir(targetRoot, { recursive: true });

  const existingDb = await fs
    .stat(path.join(targetRoot, 'control-plane.sqlite'))
    .then(() => true)
    .catch(() => false);
  const existingWillow = await fs
    .stat(path.join(targetRoot, 'willow.sqlite'))
    .then(() => true)
    .catch(() => false);

  if ((existingDb || existingWillow) && !options.force) {
    throw new Error(
      `Target directory "${targetRoot}" already contains SQLite databases. Stop the server and pass --force to overwrite.`,
    );
  }

  // 2. Remove stale WAL/SHM sidecars so SQLite never replays old frames over restored DBs
  const sidecars = [
    'control-plane.sqlite-wal',
    'control-plane.sqlite-shm',
    'willow.sqlite-wal',
    'willow.sqlite-shm',
  ];
  for (const name of sidecars) {
    await fs.rm(path.join(targetRoot, name), { force: true });
  }

  // 3. Clear old payloads (and local media if included in snapshot) so no orphan files remain
  await fs.rm(path.join(targetRoot, 'payloads'), { recursive: true, force: true });
  if (manifest.includesLocalMedia) {
    await fs.rm(path.join(targetRoot, 'media'), { recursive: true, force: true });
  }

  // 4. Write all verified files into targetDataDir
  for (const file of files) {
    const dest = path.resolve(targetRoot, file.relativePath);
    if (!dest.startsWith(`${targetRoot}${path.sep}`)) {
      throw new Error(`Refused to restore file outside target directory: "${file.relativePath}".`);
    }
    await fs.mkdir(path.dirname(dest), { recursive: true });
    await fs.writeFile(dest, file.bytes);
  }

  return {
    keyId,
    createdAt: manifest.createdAt,
    targetDataDir: targetRoot,
    restoredFileCount: files.length,
    includesLocalMedia: manifest.includesLocalMedia,
    manifest,
  };
}

/**
 * Creates an encrypted cold snapshot directly from disk without needing the HTTP server running
 * (safe to run from nightly cron / systemd timer even while the server is live, thanks to WAL + VACUUM INTO).
 */
export async function createOfflineEncryptedSnapshot(options: {
  dataDir: string;
  controlDbPath?: string;
  willowDbPath?: string;
  backupConfig: BackupConfig;
  storage?: BackupStorageAdapter;
  prune?: boolean;
}): Promise<BackupCreateResult> {
  const dataDir = path.resolve(options.dataDir);
  const controlDbPath = options.controlDbPath ?? path.join(dataDir, 'control-plane.sqlite');
  const willowDbPath = options.willowDbPath ?? path.join(dataDir, 'willow.sqlite');
  const storage = options.storage ?? createBackupStorageFromConfig(options.backupConfig);

  const controlDb = openSqliteDatabase(controlDbPath);
  const willowDb = openSqliteDatabase(willowDbPath);
  try {
    return await buildAndUploadSnapshot({
      dataDir,
      backupConfig: options.backupConfig,
      storage,
      snapshotControlDb: (dest) => vacuumSqliteInto(controlDb, dest),
      snapshotWillowDb: (dest) => vacuumSqliteInto(willowDb, dest),
      prune: options.prune !== false,
    });
  } finally {
    willowDb.close();
    controlDb.close();
  }
}

/**
 * Live server backup service wired into the isolated Agency Admin API and dashboard.
 */
export class BackupService {
  private readonly dataDir: string;
  private readonly backupConfig: BackupConfig;
  private readonly storage: BackupStorageAdapter;
  private readonly controlDb: ControlPlaneDb;
  private readonly spaceStoreManager: SpaceStoreManager;

  constructor(deps: {
    dataDir: string;
    backupConfig: BackupConfig;
    storage?: BackupStorageAdapter;
    controlDb: ControlPlaneDb;
    spaceStoreManager: SpaceStoreManager;
  }) {
    this.dataDir = deps.dataDir;
    this.backupConfig = deps.backupConfig;
    this.storage = deps.storage ?? createBackupStorageFromConfig(deps.backupConfig);
    this.controlDb = deps.controlDb;
    this.spaceStoreManager = deps.spaceStoreManager;
  }

  public async listSnapshots(): Promise<StoredBackupObject[]> {
    return this.storage.listBackups(this.backupConfig.prefix);
  }

  public async createSnapshot(options: {
    prune?: boolean;
    actor?: string;
  } = {}): Promise<BackupCreateResult> {
    const result = await buildAndUploadSnapshot({
      dataDir: this.dataDir,
      backupConfig: this.backupConfig,
      storage: this.storage,
      snapshotControlDb: (dest) => this.controlDb.backupDatabaseTo(dest),
      snapshotWillowDb: (dest) => this.spaceStoreManager.backupDatabaseTo(dest),
      prune: options.prune !== false,
    });

    this.controlDb.writeAuditLog({
      actor: options.actor?.trim() || 'admin',
      action: 'backup.create',
      targetType: 'backup',
      targetId: result.key,
      metadata: {
        keyId: result.keyId,
        fileCount: result.fileCount,
        logicalBytes: result.logicalBytes,
        encryptedBytes: result.encryptedBytes,
        includesLocalMedia: result.includesLocalMedia,
        prunedCount: result.prunedKeys.length,
      },
    });

    return result;
  }

  public async verifySnapshot(
    key: string,
    options: { actor?: string } = {},
  ): Promise<BackupVerifyResult> {
    const encrypted = await this.storage.getBackup(key);
    if (!encrypted) {
      throw new Error(`Backup snapshot "${key}" not found.`);
    }

    const { keyId, manifest } = verifyEncryptedSnapshotBytes(
      encrypted,
      this.backupConfig.encryptionKey,
    );
    const logicalBytes = manifest.files.reduce((sum, f) => sum + f.sizeBytes, 0);

    this.controlDb.writeAuditLog({
      actor: options.actor?.trim() || 'admin',
      action: 'backup.verify',
      targetType: 'backup',
      targetId: key,
      metadata: {
        keyId,
        fileCount: manifest.files.length,
        logicalBytes,
        encryptedBytes: encrypted.byteLength,
      },
    });

    return {
      key,
      keyId,
      createdAt: manifest.createdAt,
      serverVersion: manifest.serverVersion,
      fileCount: manifest.files.length,
      logicalBytes,
      encryptedBytes: encrypted.byteLength,
      includesLocalMedia: manifest.includesLocalMedia,
    };
  }
}
