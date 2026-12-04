import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  DEFAULT_FILES_APP_ID,
  FILE_RECORD_SCHEMA_URI,
  FilesApp,
} from '@molecular/app-files';
import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
} from '@molecular/protocol';
import { afterEach, describe, expect, it } from 'vitest';

import { FolderSyncEngine } from '../src/folder-sync.js';
import { FsFileStorage } from '../src/fs-file-storage.js';
import { FileLockManager } from '../src/locks.js';
import { SnapshotManager } from '../src/snapshots.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-fsync-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('FolderSyncEngine (Protected Mode) & FileLockManager', () => {
  it('protects added files as 0444, respects force-deletes without deleting from Space, enforces cross-node locks, and auto-commits edits', async () => {
    const dir = await makeTempDir();
    const syncFolderA = path.join(dir, 'node-a-files');
    await fs.mkdir(syncFolderA, { recursive: true });

    const spaceKey = generateEd25519KeyPair();
    const deviceA = generateEd25519KeyPair();
    const deviceAX25519 = generateX25519KeyPair();
    const deviceB = generateEd25519KeyPair();
    const deviceBX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: deviceA });
    const clientA = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: deviceA,
      initialStewardX25519: deviceAX25519,
      dropboxKeyPair: dropboxKey,
      initialApps: [
        {
          appId: DEFAULT_FILES_APP_ID,
          schemaUri: FILE_RECORD_SCHEMA_URI,
          visibility: ['private'],
          allowedRoles: ['steward', 'member'],
        },
      ],
    });
    const authB = await clientA.authorizeDevice({
      deviceDid: deviceB.did,
      deviceX25519PublicKey: deviceBX25519.publicKey,
      label: 'Node B Laptop',
      recipients: [{ did: deviceA.did, x25519PublicKey: deviceAX25519.publicKey }],
    });

    const clientB = new SpaceClient({
      store,
      actor: deviceB,
      actorX25519: deviceBX25519,
      preloadedEpochKeys: authB.historicalEpochKeys,
    });
    await clientB.loadState();

    const filesAppA = new FilesApp({ space: clientA });
    const storageA = new FsFileStorage(path.join(dir, 'blobs-a'));
    const snapshotsA = new SnapshotManager(path.join(dir, 'snapshots-a'), storageA);
    const locksA = new FileLockManager({ space: clientA, deviceLabel: 'Node A Desktop' });
    const locksB = new FileLockManager({ space: clientB, deviceLabel: 'Node B Laptop' });

    const autoCommitted: string[] = [];
    const engineA = new FolderSyncEngine({
      spaceDid: spaceKey.did,
      folderPath: syncFolderA,
      syncMode: 'protected',
      quotaBytes: 10 * 1024 * 1024,
      deviceLabel: 'Node A Desktop',
      filesApp: filesAppA,
      storage: storageA,
      locks: locksA,
      autoCommitDebounceMs: 250,
      onAutoCommit: (rel) => autoCommitted.push(rel),
    });

    // 1. User drops a new file into the protected folder -> ingested & chmod 0444
    const filePath = path.join(syncFolderA, 'contract.txt');
    await fs.writeFile(filePath, 'version-1-content', 'utf8');

    const scan1 = await engineA.scanLocalFolder();
    expect(scan1.added).toEqual(['contract.txt']);

    const stat1 = await fs.stat(filePath);
    expect(stat1.mode & 0o777).toBe(0o444);

    // Take a snapshot of version 1
    const snapV1 = await snapshotsA.createSnapshot({
      spaceDid: spaceKey.did,
      tier: 'hourly',
      entries: engineA.getSnapshotEntries(),
    });
    const originalSha = snapV1.entries[0]!.sha256;

    // 2. Node A unlocks the file -> Node B is blocked from acquiring lock
    await engineA.unlockFile('contract.txt', { watchForAutoCommit: true });
    const unlockedStat = await fs.stat(filePath);
    expect(unlockedStat.mode & 0o777).toBe(0o644);

    const fileId = engineA.getTrackedFiles()[0]!.fileId;
    await expect(
      locksB.acquireLock({ fileId, relativePath: 'contract.txt' }),
    ).rejects.toThrow(/locked by "Node A Desktop"/i);

    // 3. Edit unlocked file -> auto-commit watcher commits & re-locks to 0444
    await fs.writeFile(filePath, 'version-2-updated-content', 'utf8');
    // Wait for debounce + commit
    for (let i = 0; i < 20 && autoCommitted.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 80));
    }
    expect(autoCommitted).toEqual(['contract.txt']);

    const relockedStat = await fs.stat(filePath);
    expect(relockedStat.mode & 0o777).toBe(0o444);
    expect(await locksA.listActiveLocks()).toEqual([]);

    // Original v1 blob in storage was NOT mutated by the edit (hardlink was broken on unlock)
    const v1Blob = await storageA.getFileBlob(spaceKey.did, originalSha);
    expect(await v1Blob!.text()).toBe('version-1-content');

    // 4. Force-deleting locally (rm -f) stops seeding locally, does NOT restore, does NOT delete from Space
    await fs.unlink(filePath);
    const scanAfterDelete = await engineA.scanLocalFolder();
    expect(scanAfterDelete.locallyRemoved).toEqual(['contract.txt']);
    expect(engineA.getActiveSeedingHashes().size).toBe(0);

    // Space still has the file record intact
    const spaceFiles = await filesAppA.listFiles();
    expect(spaceFiles).toHaveLength(1);

    // syncRemoteToLocal does NOT auto-restore the force-deleted file
    const remoteSync = await engineA.syncRemoteToLocal();
    expect(remoteSync.materialized).toEqual([]);
    await expect(fs.access(filePath)).rejects.toThrow();

    // Restoring from snapshot brings it back cleanly as 0444
    const restored = await snapshotsA.restoreSnapshot({
      spaceDid: spaceKey.did,
      snapshotId: snapV1.id,
      targetFolder: syncFolderA,
    });
    expect(restored.restored).toHaveLength(1);
    expect(await fs.readFile(filePath, 'utf8')).toBe('version-1-content');

    engineA.close();
    await store.close();
  });

  it('syncs local edits to already-tracked files in two-way mode', async () => {
    const dir = await makeTempDir();
    const syncFolder = path.join(dir, 'two-way-files');
    await fs.mkdir(syncFolder, { recursive: true });

    const spaceKey = generateEd25519KeyPair();
    const device = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: device });
    const client = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: device,
      initialStewardX25519: deviceX25519,
      dropboxKeyPair: dropboxKey,
      initialApps: [
        {
          appId: DEFAULT_FILES_APP_ID,
          schemaUri: FILE_RECORD_SCHEMA_URI,
          visibility: ['private'],
          allowedRoles: ['steward', 'member'],
        },
      ],
    });

    const filesApp = new FilesApp({ space: client });
    const storage = new FsFileStorage(path.join(dir, 'blobs'));
    const locks = new FileLockManager({ space: client, deviceLabel: 'TwoWay Node' });

    const engine = new FolderSyncEngine({
      spaceDid: spaceKey.did,
      folderPath: syncFolder,
      syncMode: 'two-way',
      quotaBytes: 10 * 1024 * 1024,
      deviceLabel: 'TwoWay Node',
      filesApp,
      storage,
      locks,
    });

    const filePath = path.join(syncFolder, 'notes.txt');
    await fs.writeFile(filePath, 'initial-content', 'utf8');
    const scan1 = await engine.scanLocalFolder();
    expect(scan1.added).toEqual(['notes.txt']);
    expect(scan1.updated).toEqual([]);

    // Edit the already-tracked file in place
    await fs.writeFile(filePath, 'edited-content-v2', 'utf8');
    const scan2 = await engine.scanLocalFolder();
    expect(scan2.added).toEqual([]);
    expect(scan2.updated).toEqual(['notes.txt']);

    const records = await filesApp.listFiles();
    expect(records).toHaveLength(1);
    const updatedBlob = await storage.getFileBlob(spaceKey.did, records[0]!.sha256);
    expect(await updatedBlob!.text()).toBe('edited-content-v2');

    engine.close();
    await store.close();
  });
});
