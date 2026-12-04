import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  computeSha256Hex,
  DEFAULT_FILES_APP_ID,
  FILE_RECORD_SCHEMA_URI,
  FilesApp,
  MemoryFileStorage,
  type P2pFileTransport,
  SpaceFileTransferEngine,
} from '@molecular/app-files';
import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  type EphemeralChannel,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  randomBytes,
  type SyncTransport,
  toBase64Url,
} from '@molecular/protocol';
import { afterEach, describe, expect, it } from 'vitest';

import { createDefaultNodeConfig, GIB, saveNodeConfig, setNodeCategoryQuota } from '../src/config.js';
import { MolecularNodeDaemon, readLocalDaemonStatus } from '../src/daemon.js';
import { buildKeystoreFromPairing, decodeNodeKeystore } from '../src/keystore.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-daemon-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function createPairedSyncTransports(): [SyncTransport, SyncTransport] {
  const listenersA = new Set<(frame: Uint8Array) => void>();
  const listenersB = new Set<(frame: Uint8Array) => void>();

  const transportA: SyncTransport = {
    id: 'mock-sync-a',
    kind: 'ws-relay',
    send: async (frame) => {
      for (const fn of listenersB) {
        fn(frame.slice());
      }
    },
    onFrame: (listener) => {
      listenersA.add(listener);
      return () => listenersA.delete(listener);
    },
    close: async () => {
      listenersA.clear();
    },
  };

  const transportB: SyncTransport = {
    id: 'mock-sync-b',
    kind: 'ws-relay',
    send: async (frame) => {
      for (const fn of listenersA) {
        fn(frame.slice());
      }
    },
    onFrame: (listener) => {
      listenersB.add(listener);
      return () => listenersB.delete(listener);
    },
    close: async () => {
      listenersB.clear();
    },
  };

  return [transportA, transportB];
}

class MockEphemeralHub {
  private readonly peers = new Map<string, Map<string, Set<(bytes: Uint8Array) => void>>>();

  public createChannel(peerId: string): EphemeralChannel {
    const topicMap = new Map<string, Set<(bytes: Uint8Array) => void>>();
    this.peers.set(peerId, topicMap);

    return {
      publish: async (topic: string, bytes: Uint8Array) => {
        for (const [otherId, map] of this.peers.entries()) {
          if (otherId === peerId) continue;
          const set = map.get(topic);
          if (!set) continue;
          for (const listener of [...set]) {
            listener(bytes.slice());
          }
        }
      },
      subscribe: (topic: string, listener: (bytes: Uint8Array) => void) => {
        let set = topicMap.get(topic);
        if (!set) {
          set = new Set();
          topicMap.set(topic, set);
        }
        set.add(listener);
        return () => {
          set!.delete(listener);
        };
      },
    };
  }
}

class MockP2pMesh {
  private readonly peers = new Map<
    string,
    {
      listeners: Map<string, Set<(bytes: Uint8Array, peerId: string) => void>>;
      statusListeners: Set<(status: { state: string; connectedPeerCount: number }) => void>;
    }
  >();

  public createTransport(peerId: string): P2pFileTransport {
    const entry = {
      listeners: new Map<string, Set<(bytes: Uint8Array, peerId: string) => void>>(),
      statusListeners: new Set<(status: { state: string; connectedPeerCount: number }) => void>(),
    };
    this.peers.set(peerId, entry);

    const notifyAll = () => {
      for (const [, p] of this.peers.entries()) {
        const count = this.peers.size - 1;
        for (const fn of [...p.statusListeners]) {
          fn({ state: count > 0 ? 'connected' : 'idle', connectedPeerCount: count });
        }
      }
    };
    queueMicrotask(notifyAll);

    return {
      peerId,
      getConnectedPeerIds: () => [...this.peers.keys()].filter((id) => id !== peerId),
      sendToPeer: (remotePeerId: string, topic: string, bytes: Uint8Array) => {
        const target = this.peers.get(remotePeerId);
        if (!target) return false;
        const set = target.listeners.get(topic);
        if (set) {
          for (const fn of [...set]) {
            queueMicrotask(() => fn(bytes.slice(), peerId));
          }
        }
        return true;
      },
      onDirectMessage: (topic, listener) => {
        let set = entry.listeners.get(topic);
        if (!set) {
          set = new Set();
          entry.listeners.set(topic, set);
        }
        set.add(listener);
        return () => set!.delete(listener);
      },
      onStatusChange: (listener) => {
        entry.statusListeners.add(listener);
        return () => entry.statusListeners.delete(listener);
      },
    };
  }
}

async function flushTicks(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe('MolecularNodeDaemon', () => {
  it('syncs Space files, mirrors missing blobs via P2P, enforces quota, and persists across restart', async () => {
    const dataDir = await makeTempDir();
    const spaceKey = generateEd25519KeyPair();
    const stewardKey = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();
    const billingKey = generateEd25519KeyPair();
    const nodeSign = generateEd25519KeyPair();
    const nodeX25519 = generateX25519KeyPair();

    // 1. Browser/Steward creates Space, authorizes CLI node, and publishes 2 files:
    //    one small (fits quota) and one large (exceeds quota).
    const browserStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: stewardKey,
    });
    const browserClient = await SpaceClient.createSpace({
      store: browserStore,
      spaceKeyPair: spaceKey,
      initialSteward: stewardKey,
      initialStewardX25519: stewardX25519,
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
    const authorized = await browserClient.authorizeDevice({
      deviceDid: nodeSign.did,
      deviceX25519PublicKey: nodeX25519.publicKey,
      label: 'Test CLI Node',
      recipients: [{ did: stewardKey.did, x25519PublicKey: stewardX25519.publicKey }],
    });

    const browserFiles = new FilesApp({ space: browserClient });
    const smallBytes = new Uint8Array(12_000).map((_, i) => (i * 17) & 0xff);
    const smallSha = await computeSha256Hex(smallBytes);
    await browserFiles.publishFile({
      name: 'notes-backup.bin',
      sizeBytes: smallBytes.byteLength,
      sha256: smallSha,
      chunkSize: 4096,
    });

    const hugeBytes = new Uint8Array(40_000).fill(9);
    const hugeSha = await computeSha256Hex(hugeBytes);
    await browserFiles.publishFile({
      name: 'too-big.bin',
      sizeBytes: hugeBytes.byteLength,
      sha256: hugeSha,
      chunkSize: 4096,
    });

    const browserStorage = new MemoryFileStorage();
    await browserStorage.putFile(spaceKey.did, smallSha, smallBytes);
    await browserStorage.putFile(spaceKey.did, hugeSha, hugeBytes);

    // 2. Build paired node identity
    const encodedEpochs: Record<string, string> = {};
    for (const [k, v] of Object.entries(authorized.historicalEpochKeys)) {
      encodedEpochs[k] = toBase64Url(v);
    }
    const ksData = buildKeystoreFromPairing({
      serverUrl: 'https://app.molpub.online',
      appBaseUrl: 'https://app.molpub.online',
      deviceLabel: 'Test CLI Node',
      deviceSign: nodeSign,
      deviceX25519: nodeX25519,
      bundle: {
        mode: 'sovereign-local',
        spaceDid: spaceKey.did,
        stewardDid: stewardKey.did,
        stewardX25519PubKey: toBase64Url(stewardX25519.publicKey),
        subdomain: null,
        billingAuthPrivateKey: toBase64Url(billingKey.privateKey),
        rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
        dropboxPrivateKey: toBase64Url(dropboxKey.privateKey),
        historicalEpochKeys: encodedEpochs,
      },
      quotaBytes: 25_000, // Enough for smallBytes (12 KB), not hugeBytes (40 KB)
    });
    const identity = decodeNodeKeystore(ksData);

    // 3. Connect browser and CLI daemon via paired mock SyncTransport + P2P mesh
    const [browserSyncTx, nodeSyncTx] = createPairedSyncTransports();
    const hub = new MockEphemeralHub();
    const mesh = new MockP2pMesh();

    const browserEngine = new SpaceFileTransferEngine({
      spaceDid: spaceKey.did,
      storage: browserStorage,
      ephemeral: hub.createChannel('browser-peer'),
      transport: mesh.createTransport('browser-peer'),
    });
    await browserEngine.start();

    // Respond to sync pulls from the node
    const unsubBrowserSync = browserSyncTx.onFrame(async (frame) => {
      await browserStore.importArchive(frame);
      const archive = await browserStore.exportArchive();
      await browserSyncTx.send(archive);
    });

    const silentLogger = { info: () => {}, warn: () => {}, error: () => {} };
    const nodeConfig = createDefaultNodeConfig(path.join(dataDir, 'sync'));
    nodeConfig.habitat.quotas.filesBytes = 25_000;

    const daemon = new MolecularNodeDaemon({
      dataDir,
      identity,
      config: nodeConfig,
      syncTransportOverride: nodeSyncTx,
      ephemeralOverride: hub.createChannel('cli-node'),
      p2pTransportOverride: mesh.createTransport('cli-node'),
      syncIntervalMs: 0,
      logger: silentLogger,
    });

    await daemon.start();
    await flushTicks();
    const mirrorResult = await daemon.syncMissingFiles();
    await daemon.runSyncCycle();
    await flushTicks();

    // Small file was fetched & verified on disk; huge file was skipped due to quota
    expect(await daemon.fileStorage.hasFile(spaceKey.did, smallSha)).toBe(true);
    expect(await daemon.fileStorage.hasFile(spaceKey.did, hugeSha)).toBe(false);
    expect(mirrorResult.skippedQuota).toContain(hugeSha);

    // Small file was also materialized as read-only (0444) in the protected sync folder
    const syncedFilePath = path.join(nodeConfig.habitat.folders.files.path, 'notes-backup.bin');
    const syncedStat = await fs.stat(syncedFilePath);
    expect(syncedStat.mode & 0o777).toBe(0o444);

    const status = await daemon.getStatus();
    expect(status.running).toBe(true);
    expect(status.localBlobCount).toBe(1);
    expect(status.usedBlobBytes).toBe(smallBytes.byteLength);
    expect(status.indexedFileCount).toBe(2);
    expect(status.snapshotCount).toBeGreaterThanOrEqual(1);

    await daemon.stop();
    unsubBrowserSync();
    browserEngine.close();
    await browserStore.close();

    // 4. Restart daemon with an empty remote peer — local SQLite + blobs persist
    const [emptyPeerTx, nodeSyncTx2] = createPairedSyncTransports();
    const unsubEmptyPeer = emptyPeerTx.onFrame(async () => {
      await emptyPeerTx.send(
        new TextEncoder().encode(
          JSON.stringify({ version: 1, spaceDid: spaceKey.did, records: [] }),
        ),
      );
    });
    const daemon2 = new MolecularNodeDaemon({
      dataDir,
      identity,
      config: nodeConfig,
      syncTransportOverride: nodeSyncTx2,
      enableWebRtc: false,
      syncIntervalMs: 0,
      logger: silentLogger,
    });
    await daemon2.start();
    const status2 = await daemon2.getStatus();
    expect(status2.localBlobCount).toBe(1);
    expect(status2.indexedFileCount).toBe(2);

    // Local runtime status reports running, and a second concurrent daemon is rejected
    const runtimeRunning = await readLocalDaemonStatus(dataDir);
    expect(runtimeRunning.running).toBe(true);
    expect(runtimeRunning.pid).toBe(process.pid);

    const duplicateDaemon = new MolecularNodeDaemon({
      dataDir,
      identity,
      config: nodeConfig,
      syncTransportOverride: nodeSyncTx2,
      enableWebRtc: false,
      syncIntervalMs: 0,
      logger: silentLogger,
    });
    await expect(duplicateDaemon.start()).rejects.toThrow(/already running/i);

    await daemon2.stop();
    const runtimeStopped = await readLocalDaemonStatus(dataDir);
    expect(runtimeStopped.running).toBe(false);

    // Raising quota in config.json above identity.quotaBytes is honored (not capped by Math.min)
    const raisedCfg = setNodeCategoryQuota(
      createDefaultNodeConfig(path.join(dataDir, 'sync-root')),
      'habitat',
      'files',
      50 * GIB,
    );
    await saveNodeConfig(dataDir, raisedCfg);
    const daemon3 = new MolecularNodeDaemon({
      dataDir,
      identity,
      syncTransportOverride: nodeSyncTx2,
      enableWebRtc: false,
      syncIntervalMs: 0,
      logger: silentLogger,
    });
    await daemon3.start();
    const status3 = await daemon3.getStatus();
    expect(status3.quotaBytes).toBe(50 * GIB);
    await daemon3.stop();

    unsubEmptyPeer();
  });
});
