import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

import { z } from 'zod';

import type { SnapshotPolicy } from './config.js';
import type { FsFileStorage } from './fs-file-storage.js';

export const SnapshotTierSchema = z.enum(['hourly', 'daily', 'weekly']);
export type SnapshotTier = z.infer<typeof SnapshotTierSchema>;

export const SnapshotEntrySchema = z.object({
  relativePath: z.string().min(1),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  sizeBytes: z.number().int().nonnegative(),
  fileId: z.string().min(1).optional(),
});
export type SnapshotEntry = z.infer<typeof SnapshotEntrySchema>;

export const SnapshotManifestSchema = z.object({
  version: z.literal(1),
  id: z.string().min(1),
  spaceDid: z.string().min(1),
  tier: SnapshotTierSchema,
  createdAt: z.string().datetime(),
  entries: z.array(SnapshotEntrySchema),
});
export type SnapshotManifest = z.infer<typeof SnapshotManifestSchema>;

const TIER_INTERVAL_MS: Record<SnapshotTier, number> = {
  hourly: 60 * 60 * 1_000,
  daily: 24 * 60 * 60 * 1_000,
  weekly: 7 * 24 * 60 * 60 * 1_000,
};

function sanitizeSpaceDirName(spaceDid: string): string {
  return spaceDid.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 128);
}

/**
 * Materializes a content-addressed blob to a target working-tree path and
 * marks it read-only (0444) so it cannot be accidentally mutated.
 *
 * Prefers a zero-space Copy-on-Write reflink (`COPYFILE_FICLONE_FORCE`) on
 * Btrfs/XFS so even a forced `chmod +w` cannot mutate the shared blob; falls
 * back to a hardlink on ext4/tmpfs or a full copy across filesystems.
 */
export async function materializeReadOnlyFile(
  blobPath: string,
  targetPath: string,
): Promise<void> {
  await fs.mkdir(path.dirname(targetPath), { recursive: true });
  await fs.unlink(targetPath).catch(() => {});
  try {
    await fs.copyFile(blobPath, targetPath, fsSync.constants.COPYFILE_FICLONE_FORCE);
  } catch {
    try {
      await fs.link(blobPath, targetPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EXDEV' || code === 'EPERM' || code === 'EACCES') {
        await fs.copyFile(blobPath, targetPath);
      } else {
        throw err;
      }
    }
  }
  await fs.chmod(targetPath, 0o444).catch(() => {});
}

/**
 * Manages lightweight, content-addressed JSON snapshot manifests (1h / 1d / 1w)
 * referencing deduplicated blobs in FsFileStorage (ADR-005).
 */
export class SnapshotManager {
  public readonly snapshotsRootDir: string;
  private readonly storage: FsFileStorage;

  constructor(snapshotsRootDir: string, storage: FsFileStorage) {
    this.snapshotsRootDir = path.resolve(snapshotsRootDir);
    this.storage = storage;
  }

  public getSpaceSnapshotsDir(spaceDid: string): string {
    return path.join(this.snapshotsRootDir, sanitizeSpaceDirName(spaceDid));
  }

  public async createSnapshot(options: {
    spaceDid: string;
    tier: SnapshotTier;
    entries: SnapshotEntry[];
    now?: Date;
  }): Promise<SnapshotManifest> {
    const now = options.now ?? new Date();
    const stamp = now.toISOString().replace(/[:.]/g, '-');
    const id = `${options.tier}-${stamp}-${crypto.randomUUID().slice(0, 6)}`;
    const manifest: SnapshotManifest = SnapshotManifestSchema.parse({
      version: 1,
      id,
      spaceDid: options.spaceDid,
      tier: options.tier,
      createdAt: now.toISOString(),
      entries: options.entries.map((e) => ({
        ...e,
        sha256: e.sha256.toLowerCase(),
      })),
    });

    const dir = this.getSpaceSnapshotsDir(options.spaceDid);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const filePath = path.join(dir, `${id}.json`);
    const tmpPath = `${filePath}.${crypto.randomUUID().slice(0, 8)}.tmp`;
    await fs.writeFile(tmpPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
    await fs.rename(tmpPath, filePath);
    return manifest;
  }

  public async listSnapshots(spaceDid: string): Promise<SnapshotManifest[]> {
    const dir = this.getSpaceSnapshotsDir(spaceDid);
    let names: string[];
    try {
      names = await fs.readdir(dir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return [];
      }
      throw err;
    }

    const manifests: SnapshotManifest[] = [];
    for (const name of names) {
      if (!name.endsWith('.json')) {
        continue;
      }
      try {
        const raw = await fs.readFile(path.join(dir, name), 'utf8');
        manifests.push(SnapshotManifestSchema.parse(JSON.parse(raw)));
      } catch {
        // Skip corrupted or partial manifest files
      }
    }

    manifests.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return manifests;
  }

  public async getSnapshot(spaceDid: string, snapshotId: string): Promise<SnapshotManifest | null> {
    const all = await this.listSnapshots(spaceDid);
    return all.find((s) => s.id === snapshotId) ?? null;
  }

  public async deleteSnapshot(spaceDid: string, snapshotId: string): Promise<boolean> {
    const dir = this.getSpaceSnapshotsDir(spaceDid);
    const filePath = path.join(dir, `${snapshotId}.json`);
    try {
      await fs.unlink(filePath);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  /**
   * Automatically creates due hourly / daily / weekly snapshots based on elapsed time
   * since the most recent snapshot of each tier, then enforces retention counts.
   */
  public async runScheduledSnapshots(options: {
    spaceDid: string;
    entries: SnapshotEntry[];
    policy: SnapshotPolicy;
    now?: Date;
  }): Promise<SnapshotManifest[]> {
    if (!options.policy.enabled) {
      return [];
    }
    const now = options.now ?? new Date();
    const existing = await this.listSnapshots(options.spaceDid);
    const created: SnapshotManifest[] = [];

    const tiers: Array<{ tier: SnapshotTier; retain: number }> = [
      { tier: 'hourly', retain: options.policy.retainHourly },
      { tier: 'daily', retain: options.policy.retainDaily },
      { tier: 'weekly', retain: options.policy.retainWeekly },
    ];

    for (const { tier, retain } of tiers) {
      if (retain <= 0) {
        continue;
      }
      const tierExisting = existing.filter((s) => s.tier === tier);
      const latest = tierExisting[0];
      const elapsedMs = latest ? now.getTime() - new Date(latest.createdAt).getTime() : Infinity;
      if (elapsedMs >= TIER_INTERVAL_MS[tier]) {
        const snap = await this.createSnapshot({
          spaceDid: options.spaceDid,
          tier,
          entries: options.entries,
          now,
        });
        created.push(snap);
      }
    }

    await this.enforceRetentionCounts(options.spaceDid, options.policy);
    return created;
  }

  public async enforceRetentionCounts(
    spaceDid: string,
    policy: SnapshotPolicy,
  ): Promise<string[]> {
    const existing = await this.listSnapshots(spaceDid);
    const limits: Record<SnapshotTier, number> = {
      hourly: policy.retainHourly,
      daily: policy.retainDaily,
      weekly: policy.retainWeekly,
    };
    const deleted: string[] = [];

    for (const tier of ['hourly', 'daily', 'weekly'] as const) {
      const list = existing.filter((s) => s.tier === tier);
      const excess = list.slice(limits[tier]);
      for (const snap of excess) {
        if (await this.deleteSnapshot(spaceDid, snap.id)) {
          deleted.push(snap.id);
        }
      }
    }

    return deleted;
  }

  /**
   * Collects all SHA-256 hashes still referenced by any retained snapshot for `spaceDid`.
   */
  public async collectSnapshotReferencedHashes(spaceDid: string): Promise<Set<string>> {
    const manifests = await this.listSnapshots(spaceDid);
    const refs = new Set<string>();
    for (const m of manifests) {
      for (const entry of m.entries) {
        refs.add(entry.sha256.toLowerCase());
      }
    }
    return refs;
  }

  /**
   * Removes blobs not referenced by `activeHashes` or any retained snapshot.
   * If total blob usage still exceeds `quotaBytes`, prunes oldest snapshots first
   * and sweeps newly unreferenced blobs until within quota (or no snapshots remain).
   */
  public async pruneBlobsAndSnapshots(options: {
    spaceDid: string;
    activeHashes: Set<string>;
    quotaBytes: number;
  }): Promise<{ deletedBlobs: string[]; prunedSnapshots: string[]; reclaimedBytes: number }> {
    const deletedBlobs: string[] = [];
    const prunedSnapshots: string[] = [];
    let reclaimedBytes = 0;

    const sweepUnreferenced = async (): Promise<void> => {
      const snapRefs = await this.collectSnapshotReferencedHashes(options.spaceDid);
      const localFiles = await this.storage.listFiles(options.spaceDid);
      for (const f of localFiles) {
        const hash = f.sha256.toLowerCase();
        if (!options.activeHashes.has(hash) && !snapRefs.has(hash)) {
          await this.storage.deleteFile(options.spaceDid, hash);
          deletedBlobs.push(hash);
          reclaimedBytes += f.sizeBytes;
        }
      }
    };

    await sweepUnreferenced();

    let usage = await this.storage.getUsageBytes(options.spaceDid);
    if (usage <= options.quotaBytes) {
      return { deletedBlobs, prunedSnapshots, reclaimedBytes };
    }

    // Prune oldest snapshots first (oldest createdAt regardless of tier)
    const snapshots = (await this.listSnapshots(options.spaceDid)).reverse();
    for (const snap of snapshots) {
      if (usage <= options.quotaBytes) {
        break;
      }
      if (await this.deleteSnapshot(options.spaceDid, snap.id)) {
        prunedSnapshots.push(snap.id);
        await sweepUnreferenced();
        usage = await this.storage.getUsageBytes(options.spaceDid);
      }
    }

    return { deletedBlobs, prunedSnapshots, reclaimedBytes };
  }

  /**
   * Restores one or all files from a snapshot into `targetFolder` as read-only (0444)
   * files backed by the local content-addressed blob store.
   */
  public async restoreSnapshot(options: {
    spaceDid: string;
    snapshotId: string;
    targetFolder: string;
    relativePath?: string;
    overwrite?: boolean;
  }): Promise<{ restored: SnapshotEntry[]; missingBlobs: SnapshotEntry[] }> {
    const snapshot = await this.getSnapshot(options.spaceDid, options.snapshotId);
    if (!snapshot) {
      throw new Error(`Snapshot "${options.snapshotId}" not found.`);
    }

    const entries = options.relativePath
      ? snapshot.entries.filter((e) => e.relativePath === options.relativePath)
      : snapshot.entries;

    const restored: SnapshotEntry[] = [];
    const missingBlobs: SnapshotEntry[] = [];
    const resolvedRoot = path.resolve(options.targetFolder);

    for (const entry of entries) {
      const safeTarget = path.resolve(resolvedRoot, entry.relativePath);
      if (
        safeTarget !== resolvedRoot &&
        !safeTarget.startsWith(`${resolvedRoot}${path.sep}`)
      ) {
        throw new Error(`Unsafe snapshot path "${entry.relativePath}".`);
      }

      if (!(await this.storage.hasFile(options.spaceDid, entry.sha256))) {
        missingBlobs.push(entry);
        continue;
      }

      if (!options.overwrite) {
        try {
          await fs.access(safeTarget);
          continue; // Already exists locally; leave untouched unless overwrite=true
        } catch {
          // Missing locally -> restore
        }
      }

      const blobPath = this.storage.getBlobPath(options.spaceDid, entry.sha256);
      await materializeReadOnlyFile(blobPath, safeTarget);
      restored.push(entry);
    }

    return { restored, missingBlobs };
  }
}
