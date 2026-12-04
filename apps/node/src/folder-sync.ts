import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

import type { FileRecord, FilesApp } from '@molecular/app-files';

import type { FolderSyncMode } from './config.js';
import { computeStreamSha256Hex, type FsFileStorage } from './fs-file-storage.js';
import { assertRealPathInsideRoot } from './fs-safety.js';
import type { FileLockManager } from './locks.js';
import { materializeReadOnlyFile, type SnapshotEntry } from './snapshots.js';

export interface TrackedSyncFile {
  relativePath: string;
  fileId: string;
  sha256: string;
  sizeBytes: number;
  unlocked: boolean;
  locallyDeleted: boolean;
  updatedAt: string;
}

export interface FolderSyncEngineOptions {
  spaceDid: string;
  folderPath: string;
  syncMode: FolderSyncMode;
  quotaBytes: number;
  deviceLabel: string;
  filesApp: FilesApp;
  storage: FsFileStorage;
  locks: FileLockManager;
  autoCommitDebounceMs?: number;
  onAutoCommit?: (relativePath: string, changed: boolean) => void;
  onError?: (err: Error) => void;
}

function normalizeRelativePath(rel: string): string {
  const cleaned = rel.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
  const parts = cleaned.split('/').filter((p) => p.length > 0);
  if (parts.length === 0 || parts.some((p) => p === '.' || p === '..')) {
    throw new Error(`Invalid relative path "${rel}".`);
  }
  return parts.join('/');
}

export function fileRecordToRelativePath(record: Pick<FileRecord, 'folder' | 'name'>): string {
  return record.folder ? `${record.folder}/${record.name}` : record.name;
}

export function splitRelativePath(relativePath: string): { folder?: string; name: string } {
  const normalized = normalizeRelativePath(relativePath);
  const idx = normalized.lastIndexOf('/');
  if (idx === -1) {
    return { name: normalized };
  }
  return {
    folder: normalized.slice(0, idx),
    name: normalized.slice(idx + 1),
  };
}

function buildConflictFileName(relativePath: string, deviceLabel: string, nowMs = Date.now()): string {
  const safeDevice = deviceLabel
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 24) || 'device';
  const ext = path.extname(relativePath);
  const base = ext ? relativePath.slice(0, -ext.length) : relativePath;
  const stamp = new Date(nowMs).toISOString().replace(/[:.]/g, '-');
  return `${base}.conflict-${safeDevice}-${stamp}${ext}`;
}

async function copyFileIntoBlobStorage(
  storage: FsFileStorage,
  spaceDid: string,
  sha256: string,
  sourcePath: string,
): Promise<number> {
  if (await storage.hasFile(spaceDid, sha256)) {
    const stat = await fs.stat(sourcePath);
    return stat.size;
  }
  const spaceDir = storage.getSpaceDir(spaceDid);
  await fs.mkdir(spaceDir, { recursive: true });
  const finalPath = storage.getBlobPath(spaceDid, sha256);
  const tmpPath = path.join(spaceDir, `${sha256}.${crypto.randomUUID().slice(0, 8)}.part`);
  try {
    await fs.copyFile(sourcePath, tmpPath);
    await fs.rename(tmpPath, finalPath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
  const stat = await fs.stat(finalPath);
  return stat.size;
}

/**
 * Breaks a hardlink in-place (copy-on-write) so unlocking a working-tree file
 * can never mutate the shared content-addressed blob or snapshots.
 */
async function breakHardlinkAndMakeWritable(filePath: string): Promise<void> {
  const tmpPath = `${filePath}.${crypto.randomUUID().slice(0, 8)}.unlock.tmp`;
  try {
    await fs.copyFile(filePath, tmpPath);
    await fs.chmod(tmpPath, 0o644);
    await fs.unlink(filePath);
    await fs.rename(tmpPath, filePath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
}

async function walkFilesRecursive(rootDir: string, prefix = ''): Promise<string[]> {
  let entries: fsSync.Dirent[];
  try {
    entries = await fs.readdir(rootDir, { withFileTypes: true });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return [];
    }
    throw err;
  }

  const out: string[] = [];
  for (const entry of entries) {
    // Skip hidden/temp files
    if (entry.name.startsWith('.') || entry.name.endsWith('.tmp') || entry.name.endsWith('.part')) {
      continue;
    }
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      const nested = await walkFilesRecursive(full, rel);
      out.push(...nested);
    } else if (entry.isFile()) {
      out.push(rel);
    }
  }
  return out;
}

/**
 * Manages synchronization between a local OS folder and a Molecular Space's
 * FilesApp + FsFileStorage, implementing Protected (immutable 0444 by default),
 * Receive-Only, and Two-Way modes with advisory locks and auto-commit/re-lock.
 */
export class FolderSyncEngine {
  public readonly spaceDid: string;
  public readonly folderPath: string;
  public readonly syncMode: FolderSyncMode;

  private readonly quotaBytes: number;
  private readonly deviceLabel: string;
  private readonly filesApp: FilesApp;
  private readonly storage: FsFileStorage;
  private readonly locks: FileLockManager;
  private readonly autoCommitDebounceMs: number;
  private readonly onAutoCommit?: (relativePath: string, changed: boolean) => void;
  private readonly onError?: (err: Error) => void;

  private readonly tracked = new Map<string, TrackedSyncFile>();
  private readonly unlockWatchers = new Map<string, fsSync.FSWatcher>();
  private readonly autoCommitTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor(options: FolderSyncEngineOptions) {
    this.spaceDid = options.spaceDid;
    this.folderPath = path.resolve(options.folderPath);
    this.syncMode = options.syncMode;
    this.quotaBytes = options.quotaBytes;
    this.deviceLabel = options.deviceLabel;
    this.filesApp = options.filesApp;
    this.storage = options.storage;
    this.locks = options.locks;
    this.autoCommitDebounceMs = options.autoCommitDebounceMs ?? 2_000;
    this.onAutoCommit = options.onAutoCommit;
    this.onError = options.onError;
  }

  public getTrackedFiles(): TrackedSyncFile[] {
    return [...this.tracked.values()];
  }

  public getActiveSeedingHashes(): Set<string> {
    const hashes = new Set<string>();
    for (const item of this.tracked.values()) {
      if (!item.locallyDeleted) {
        hashes.add(item.sha256.toLowerCase());
      }
    }
    return hashes;
  }

  public getSnapshotEntries(): SnapshotEntry[] {
    const entries: SnapshotEntry[] = [];
    for (const item of this.tracked.values()) {
      if (!item.locallyDeleted) {
        entries.push({
          relativePath: item.relativePath,
          sha256: item.sha256,
          sizeBytes: item.sizeBytes,
          fileId: item.fileId,
        });
      }
    }
    entries.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
    return entries;
  }

  private async resolveSafePath(
    relativePath: string,
  ): Promise<{ normalized: string; fullPath: string }> {
    const normalized = normalizeRelativePath(relativePath);
    const fullPath = path.resolve(this.folderPath, normalized);
    await assertRealPathInsideRoot(this.folderPath, fullPath);
    return { normalized, fullPath };
  }

  /**
   * Populates the in-memory `tracked` map from remote `FilesApp` metadata
   * without touching or overwriting any files on disk. Used by one-shot CLI
   * commands (`unlock`, `lock`, `rm`) so unlocked/edited files are never clobbered.
   */
  public async hydrateTrackedFromRemote(): Promise<TrackedSyncFile[]> {
    const records = await this.filesApp.listFiles({ reverse: false });
    const activeLocks = await this.locks.listActiveLocks().catch(() => []);
    const lockedBySelf = new Set(
      activeLocks
        .filter((l) => l.holderDid === this.locks.actorDid)
        .map((l) => l.fileId),
    );

    const latestByPath = new Map<string, FileRecord>();
    for (const rec of records) {
      latestByPath.set(fileRecordToRelativePath(rec), rec);
    }

    for (const [rel, rec] of latestByPath.entries()) {
      const hash = rec.sha256.toLowerCase();
      if (!this.tracked.has(rel)) {
        this.tracked.set(rel, {
          relativePath: rel,
          fileId: rec.id,
          sha256: hash,
          sizeBytes: rec.sizeBytes,
          unlocked: lockedBySelf.has(rec.id),
          locallyDeleted: false,
          updatedAt: rec.createdAt,
        });
      }
    }

    return this.getTrackedFiles();
  }

  /**
   * Scans the local working tree for newly added files, force-deleted files,
   * and (in two-way mode) modifications.
   */
  public async scanLocalFolder(): Promise<{
    added: string[];
    updated: string[];
    locallyRemoved: string[];
    skippedQuota: string[];
  }> {
    await fs.mkdir(this.folderPath, { recursive: true });
    const onDisk = new Set(await walkFilesRecursive(this.folderPath));
    const added: string[] = [];
    const updated: string[] = [];
    const locallyRemoved: string[] = [];
    const skippedQuota: string[] = [];

    // 1. Detect newly added files (and local modifications in two-way mode); ignored in receive-only
    if (this.syncMode !== 'receive-only') {
      const existingRemoteRecords = await this.filesApp.listFiles({ reverse: false });
      const remoteByPathAndHash = new Map<string, FileRecord>();
      for (const rec of existingRemoteRecords) {
        remoteByPathAndHash.set(
          `${fileRecordToRelativePath(rec)}::${rec.sha256.toLowerCase()}`,
          rec,
        );
      }

      for (const rel of onDisk) {
        const existing = this.tracked.get(rel);
        const { fullPath } = await this.resolveSafePath(rel);
        const stat = await fs.stat(fullPath);
        if (existing && !existing.locallyDeleted) {
          if (this.syncMode === 'two-way') {
            const newSha = await computeStreamSha256Hex(fullPath);
            if (newSha !== existing.sha256) {
              const alreadyStored = await this.storage.hasFile(this.spaceDid, newSha);
              if (!alreadyStored) {
                const usage = await this.storage.getUsageBytes(this.spaceDid);
                if (usage + stat.size > this.quotaBytes) {
                  skippedQuota.push(rel);
                  continue;
                }
                await copyFileIntoBlobStorage(this.storage, this.spaceDid, newSha, fullPath);
              }
              const { folder, name } = splitRelativePath(rel);
              const newRecord = await this.filesApp.publishFile({
                name,
                ...(folder ? { folder } : {}),
                sizeBytes: stat.size,
                sha256: newSha,
              });
              await this.filesApp.deleteFile(existing.fileId);
              existing.fileId = newRecord.id;
              existing.sha256 = newSha;
              existing.sizeBytes = stat.size;
              existing.updatedAt = new Date().toISOString();
              updated.push(rel);
            }
          } else if (
            this.syncMode === 'protected' &&
            !existing.unlocked &&
            stat.size !== existing.sizeBytes
          ) {
            this.onError?.(
              new Error(
                `Protected file "${rel}" changed size on disk without unlock (expected ${existing.sizeBytes} bytes, got ${stat.size}). Run "molecular-node verify" to check blob integrity.`,
              ),
            );
          }
          continue;
        }
        const sha256 = await computeStreamSha256Hex(fullPath);

        // Adopt already-indexed Space files across daemon restarts without duplicating FileRecords
        const matchingRemote = remoteByPathAndHash.get(`${rel}::${sha256}`);
        if (matchingRemote) {
          if (!(await this.storage.hasFile(this.spaceDid, sha256))) {
            await copyFileIntoBlobStorage(this.storage, this.spaceDid, sha256, fullPath);
          }
          if (this.syncMode === 'protected') {
            await materializeReadOnlyFile(this.storage.getBlobPath(this.spaceDid, sha256), fullPath);
          }
          this.tracked.set(rel, {
            relativePath: rel,
            fileId: matchingRemote.id,
            sha256,
            sizeBytes: stat.size,
            unlocked: false,
            locallyDeleted: false,
            updatedAt: new Date().toISOString(),
          });
          continue;
        }

        const alreadyStored = await this.storage.hasFile(this.spaceDid, sha256);
        if (!alreadyStored) {
          const usage = await this.storage.getUsageBytes(this.spaceDid);
          if (usage + stat.size > this.quotaBytes) {
            skippedQuota.push(rel);
            continue;
          }
          await copyFileIntoBlobStorage(this.storage, this.spaceDid, sha256, fullPath);
        }

        const { folder, name } = splitRelativePath(rel);
        const record = await this.filesApp.publishFile({
          name,
          ...(folder ? { folder } : {}),
          sizeBytes: stat.size,
          sha256,
        });

        // In protected mode, replace working-tree file with 0444 hardlink to blob store
        if (this.syncMode === 'protected') {
          await materializeReadOnlyFile(this.storage.getBlobPath(this.spaceDid, sha256), fullPath);
        }

        this.tracked.set(rel, {
          relativePath: rel,
          fileId: record.id,
          sha256,
          sizeBytes: stat.size,
          unlocked: false,
          locallyDeleted: false,
          updatedAt: new Date().toISOString(),
        });
        added.push(rel);
      }
    }

    // 2. Detect force-deleted local files
    for (const [rel, item] of this.tracked.entries()) {
      if (item.locallyDeleted || onDisk.has(rel)) {
        continue;
      }
      if (this.syncMode === 'two-way') {
        await this.filesApp.deleteFile(item.fileId);
        this.tracked.delete(rel);
        locallyRemoved.push(rel);
      } else {
        // Protected & receive-only: DO NOT restore and DO NOT delete from Space.
        // Just stop seeding locally; recoverable from local snapshots.
        item.locallyDeleted = true;
        item.unlocked = false;
        item.updatedAt = new Date().toISOString();
        this.stopUnlockWatcher(rel);
        locallyRemoved.push(rel);
      }
    }

    return { added, updated, locallyRemoved, skippedQuota };
  }

  /**
   * Materializes Space files that exist in FsFileStorage into the local working tree.
   * Respects locally force-deleted files in protected mode and creates conflict copies
   * if a remote update collides with a locally unlocked & edited file.
   */
  public async syncRemoteToLocal(): Promise<{
    materialized: string[];
    conflicts: string[];
  }> {
    await fs.mkdir(this.folderPath, { recursive: true });
    const records = await this.filesApp.listFiles({ reverse: false });
    const materialized: string[] = [];
    const conflicts: string[] = [];

    // Keep latest record per relativePath
    const latestByPath = new Map<string, FileRecord>();
    for (const rec of records) {
      latestByPath.set(fileRecordToRelativePath(rec), rec);
    }

    for (const [rel, rec] of latestByPath.entries()) {
      const hash = rec.sha256.toLowerCase();
      if (!(await this.storage.hasFile(this.spaceDid, hash))) {
        continue;
      }

      const existing = this.tracked.get(rel);
      if (existing?.locallyDeleted && this.syncMode !== 'two-way') {
        // User force-deleted locally: do not auto-restore
        continue;
      }
      if (existing && existing.sha256 === hash && !existing.locallyDeleted) {
        continue;
      }

      const { fullPath } = await this.resolveSafePath(rel);
      const blobPath = this.storage.getBlobPath(this.spaceDid, hash);

      if (existing?.unlocked) {
        // Conflict: file is unlocked locally while a new remote version arrived
        const conflictRel = buildConflictFileName(rel, this.deviceLabel);
        const { fullPath: conflictFull } = await this.resolveSafePath(conflictRel);
        await materializeReadOnlyFile(blobPath, conflictFull);
        conflicts.push(conflictRel);
        continue;
      }

      if (this.syncMode === 'two-way') {
        await fs.mkdir(path.dirname(fullPath), { recursive: true });
        await fs.copyFile(blobPath, fullPath);
      } else {
        await materializeReadOnlyFile(blobPath, fullPath);
      }

      this.tracked.set(rel, {
        relativePath: rel,
        fileId: rec.id,
        sha256: hash,
        sizeBytes: rec.sizeBytes,
        unlocked: false,
        locallyDeleted: false,
        updatedAt: new Date().toISOString(),
      });
      materialized.push(rel);
    }

    return { materialized, conflicts };
  }

  /**
   * Unlocks a protected file for editing: acquires an advisory Space lock
   * (blocking other online nodes), breaks the hardlink, makes the file writable
   * (0644), and watches it for auto-commit / re-lock after saving.
   */
  public async unlockFile(
    relativePath: string,
    options: { force?: boolean; ttlSeconds?: number; watchForAutoCommit?: boolean } = {},
  ): Promise<TrackedSyncFile> {
    const { normalized, fullPath } = await this.resolveSafePath(relativePath);
    const item = this.tracked.get(normalized);
    if (!item || item.locallyDeleted) {
      throw new Error(`Tracked file "${normalized}" is not present locally.`);
    }

    const currentSha256 = await computeStreamSha256Hex(fullPath);
    if (currentSha256 !== item.sha256.toLowerCase()) {
      throw new Error(
        `Protected file "${normalized}" failed integrity check before unlock (expected ${item.sha256}, got ${currentSha256}). Run "molecular-node verify" to inspect/quarantine corrupted blobs.`,
      );
    }

    await this.locks.acquireLock({
      fileId: item.fileId,
      relativePath: normalized,
      ttlSeconds: options.ttlSeconds,
      force: options.force,
    });

    await breakHardlinkAndMakeWritable(fullPath);
    item.unlocked = true;
    item.updatedAt = new Date().toISOString();

    if (options.watchForAutoCommit !== false) {
      this.startUnlockWatcher(normalized, fullPath);
    }

    return item;
  }

  /**
   * Commits an unlocked file: hashes the updated content, publishes the new
   * FileRecord if changed, re-applies 0444 protection (hardlinked to the new blob),
   * and releases the advisory Space lock.
   */
  public async commitUnlockedFile(
    relativePath: string,
  ): Promise<{ changed: boolean; file: TrackedSyncFile }> {
    const { normalized, fullPath } = await this.resolveSafePath(relativePath);
    const item = this.tracked.get(normalized);
    if (!item || !item.unlocked) {
      throw new Error(`File "${normalized}" is not currently unlocked.`);
    }

    this.stopUnlockWatcher(normalized);

    const newSha = await computeStreamSha256Hex(fullPath);
    const stat = await fs.stat(fullPath);
    const changed = newSha !== item.sha256;
    const oldFileId = item.fileId;

    if (changed) {
      await copyFileIntoBlobStorage(this.storage, this.spaceDid, newSha, fullPath);
      const { folder, name } = splitRelativePath(normalized);
      const newRecord = await this.filesApp.publishFile({
        name,
        ...(folder ? { folder } : {}),
        sizeBytes: stat.size,
        sha256: newSha,
      });
      await this.filesApp.deleteFile(oldFileId);
      item.fileId = newRecord.id;
      item.sha256 = newSha;
      item.sizeBytes = stat.size;
    }

    if (this.syncMode === 'protected') {
      await materializeReadOnlyFile(this.storage.getBlobPath(this.spaceDid, item.sha256), fullPath);
    }

    item.unlocked = false;
    item.updatedAt = new Date().toISOString();
    await this.locks.releaseLock(oldFileId, { force: true });

    return { changed, file: item };
  }

  /**
   * Explicitly deletes a file from the Space (refused if locked by another node
   * unless `force: true`). Local blob remains in FsFileStorage until snapshots prune it.
   */
  public async deleteSpaceFile(
    relativePath: string,
    options: { force?: boolean } = {},
  ): Promise<void> {
    const { normalized, fullPath } = await this.resolveSafePath(relativePath);
    const item = this.tracked.get(normalized);
    if (!item) {
      throw new Error(`Tracked file "${normalized}" not found.`);
    }

    const activeLock = await this.locks.getActiveLock(item.fileId);
    if (activeLock && activeLock.holderDid !== this.locks.actorDid && !options.force) {
      throw new Error(
        `Cannot delete "${normalized}": locked by "${activeLock.deviceLabel}" until ${activeLock.expiresAt}.`,
      );
    }

    this.stopUnlockWatcher(normalized);
    await this.filesApp.deleteFile(item.fileId);
    await this.locks.releaseLock(item.fileId, { force: true }).catch(() => {});
    await fs.unlink(fullPath).catch(() => {});
    this.tracked.delete(normalized);
  }

  public close(): void {
    for (const rel of [...this.unlockWatchers.keys()]) {
      this.stopUnlockWatcher(rel);
    }
    for (const timer of this.autoCommitTimers.values()) {
      clearTimeout(timer);
    }
    this.autoCommitTimers.clear();
  }

  private startUnlockWatcher(relativePath: string, fullPath: string): void {
    this.stopUnlockWatcher(relativePath);
    try {
      const watcher = fsSync.watch(fullPath, () => {
        const prev = this.autoCommitTimers.get(relativePath);
        if (prev) {
          clearTimeout(prev);
        }
        const timer = setTimeout(() => {
          this.autoCommitTimers.delete(relativePath);
          void this.commitUnlockedFile(relativePath)
            .then(({ changed }) => {
              this.onAutoCommit?.(relativePath, changed);
            })
            .catch((err) => {
              this.onError?.(err instanceof Error ? err : new Error(String(err)));
            });
        }, this.autoCommitDebounceMs);
        this.autoCommitTimers.set(relativePath, timer);
      });
      this.unlockWatchers.set(relativePath, watcher);
    } catch {
      // fs.watch may be unavailable on some filesystems; explicit commit still works
    }
  }

  private stopUnlockWatcher(relativePath: string): void {
    const timer = this.autoCommitTimers.get(relativePath);
    if (timer) {
      clearTimeout(timer);
      this.autoCommitTimers.delete(relativePath);
    }
    const watcher = this.unlockWatchers.get(relativePath);
    if (watcher) {
      watcher.close();
      this.unlockWatchers.delete(relativePath);
    }
  }
}
