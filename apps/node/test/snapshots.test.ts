import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { computeSha256Hex } from '@molecular/app-files';
import { afterEach, describe, expect, it } from 'vitest';

import { FsFileStorage } from '../src/fs-file-storage.js';
import { SnapshotManager } from '../src/snapshots.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-snap-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('SnapshotManager (1h / 1d / 1w)', () => {
  const spaceDid = 'did:key:z6MkSnapshotSpace0001';

  it('retains snapshot-referenced blobs, restores force-deleted files as 0444, and prunes oldest snapshots over quota', async () => {
    const dir = await makeTempDir();
    const storage = new FsFileStorage(path.join(dir, 'blobs'));
    const snapshots = new SnapshotManager(path.join(dir, 'snapshots'), storage);
    const workDir = path.join(dir, 'work');

    const dataA = new Uint8Array(6_000).fill(1);
    const shaA = await computeSha256Hex(dataA);
    await storage.putFile(spaceDid, shaA, dataA);

    const dataB = new Uint8Array(6_000).fill(2);
    const shaB = await computeSha256Hex(dataB);
    await storage.putFile(spaceDid, shaB, dataB);

    const t0 = new Date('2026-12-03T10:00:00.000Z');
    const snap1 = await snapshots.createSnapshot({
      spaceDid,
      tier: 'hourly',
      entries: [{ relativePath: 'docs/report.pdf', sha256: shaA, sizeBytes: dataA.byteLength }],
      now: t0,
    });

    const t1 = new Date('2026-12-03T11:00:00.000Z');
    await snapshots.createSnapshot({
      spaceDid,
      tier: 'daily',
      entries: [{ relativePath: 'docs/new.pdf', sha256: shaB, sizeBytes: dataB.byteLength }],
      now: t1,
    });

    // Even if shaA is no longer active (force-deleted), snapshot keeps blob A alive when within quota
    const gcWithinQuota = await snapshots.pruneBlobsAndSnapshots({
      spaceDid,
      activeHashes: new Set([shaB]),
      quotaBytes: 20_000,
    });
    expect(gcWithinQuota.deletedBlobs).toEqual([]);
    expect(await storage.hasFile(spaceDid, shaA)).toBe(true);

    // Restore deleted file from snap1 into workDir -> materialized as read-only 0444
    const restoreRes = await snapshots.restoreSnapshot({
      spaceDid,
      snapshotId: snap1.id,
      targetFolder: workDir,
    });
    expect(restoreRes.restored).toHaveLength(1);
    const restoredPath = path.join(workDir, 'docs', 'report.pdf');
    const restoredStat = await fs.stat(restoredPath);
    expect(restoredStat.mode & 0o777).toBe(0o444);

    // When quota drops below 12 KB, oldest snapshot (snap1) is pruned and shaA is reclaimed
    const gcOverQuota = await snapshots.pruneBlobsAndSnapshots({
      spaceDid,
      activeHashes: new Set([shaB]),
      quotaBytes: 8_000,
    });
    expect(gcOverQuota.prunedSnapshots).toEqual([snap1.id]);
    expect(gcOverQuota.deletedBlobs).toEqual([shaA]);
    expect(await storage.hasFile(spaceDid, shaA)).toBe(false);
    expect(await storage.hasFile(spaceDid, shaB)).toBe(true);
  });

  it('runs scheduled hourly/daily/weekly snapshots and enforces retention counts', async () => {
    const dir = await makeTempDir();
    const storage = new FsFileStorage(path.join(dir, 'blobs'));
    const snapshots = new SnapshotManager(path.join(dir, 'snapshots'), storage);

    const policy = { enabled: true, retainHourly: 1, retainDaily: 1, retainWeekly: 1 };
    const entries = [{ relativePath: 'a.txt', sha256: 'a'.repeat(64), sizeBytes: 10 }];

    const t0 = new Date('2026-12-03T10:00:00.000Z');
    const created0 = await snapshots.runScheduledSnapshots({ spaceDid, entries, policy, now: t0 });
    expect(created0.map((s) => s.tier).sort()).toEqual(['daily', 'hourly', 'weekly']);

    // 30 minutes later: no new snapshots due
    const tHalf = new Date('2026-12-03T10:30:00.000Z');
    const createdHalf = await snapshots.runScheduledSnapshots({ spaceDid, entries, policy, now: tHalf });
    expect(createdHalf).toHaveLength(0);

    // 2 hours later: 1 new hourly created, old hourly pruned (still 3 total)
    const t2h = new Date('2026-12-03T12:00:00.000Z');
    const created2h = await snapshots.runScheduledSnapshots({ spaceDid, entries, policy, now: t2h });
    expect(created2h.map((s) => s.tier)).toEqual(['hourly']);
    const remaining = await snapshots.listSnapshots(spaceDid);
    expect(remaining).toHaveLength(3);
  });
});
