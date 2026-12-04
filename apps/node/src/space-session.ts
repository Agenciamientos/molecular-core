import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';

import { DEFAULT_DOCS_APP_ID, DocsApp } from '@molecular/app-docs';
import {
  DEFAULT_FILES_APP_ID,
  type FileRecord,
  FilesApp,
  type LocalFileStorage,
  type P2pFileTransport,
  SpaceFileTransferEngine,
} from '@molecular/app-files';
import { SpaceClient } from '@molecular/core';
import { createNodeWillowSpaceStore, type NodeWillowSpaceStoreHandle } from '@molecular/core/node';
import {
  type CapabilityToken,
  type Ed25519KeyPair,
  type EphemeralChannel,
  isPathCoveredByCapabilities,
  type SpaceKind,
  type SyncTransport,
  type X25519KeyPair,
} from '@molecular/protocol';
import {
  type RtcIceServerConfig,
  type RtcPeerConnectionFactory,
  WebRtcP2pTransport,
} from '@molecular/shims';

import type { FolderMappingConfig, FolderSyncMode, LockPolicy, SnapshotPolicy } from './config.js';
import { DocsSyncEngine } from './docs-sync.js';
import { FolderSyncEngine } from './folder-sync.js';
import { FsFileStorage } from './fs-file-storage.js';
import { FileLockManager } from './locks.js';
import { SnapshotManager } from './snapshots.js';
import { createWeriftPeerConnectionFactory } from './webrtc-adapter.js';

export interface SessionLogger {
  info(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

export interface SpaceSyncSessionOptions {
  dataDir: string;
  db: DatabaseSync;
  payloadsDir: string;
  spaceDid: string;
  label: string;
  kind: SpaceKind;
  actorSign: Ed25519KeyPair;
  actorX25519: X25519KeyPair;
  deviceLabel: string;
  historicalEpochKeys?: Record<number, Uint8Array>;
  capability?: CapabilityToken;
  filesQuotaBytes: number;
  docsQuotaBytes: number;
  filesFolder: FolderMappingConfig;
  docsFolder: FolderMappingConfig;
  snapshotsPolicy: SnapshotPolicy;
  locksPolicy: LockPolicy;
  storage: LocalFileStorage;
  syncTransport: SyncTransport;
  ephemeral?: EphemeralChannel | null;
  enableWebRtc: boolean;
  iceServers?: RtcIceServerConfig[];
  rtcPeerConnectionFactory?: RtcPeerConnectionFactory;
  p2pTransportOverride?: P2pFileTransport;
  logger: SessionLogger;
}

export interface SpaceSessionStatus {
  spaceDid: string;
  label: string;
  kind: SpaceKind;
  quotaBytes: number;
  usedBlobBytes: number;
  localBlobCount: number;
  indexedFileCount: number;
  connectedPeerCount: number;
  snapshotCount: number;
  activeLockCount: number;
}

function resolveEffectiveSyncMode(
  configured: FolderSyncMode,
  appId: string,
  actorDid: string,
  capability?: CapabilityToken,
): FolderSyncMode {
  if (!capability) {
    return configured;
  }
  const canWrite =
    isPathCoveredByCapabilities(`/apps/${appId}/probe`, capability.caps, 'app/write') ||
    isPathCoveredByCapabilities(`/apps/${appId}/by/${actorDid}/probe`, capability.caps, 'app/write');
  return canWrite ? configured : 'receive-only';
}

/**
 * Manages Willow persistence, P2P WebRTC file transfer, protected folder sync,
 * Markdown Docs sync, snapshots, and advisory locks for a single Space (Habitat or Group).
 */
export class SpaceSyncSession {
  public readonly spaceDid: string;
  public readonly label: string;
  public readonly kind: SpaceKind;

  private readonly options: SpaceSyncSessionOptions;
  private storeHandle: NodeWillowSpaceStoreHandle | null = null;
  private spaceClient: SpaceClient | null = null;
  private filesApp: FilesApp | null = null;
  private docsApp: DocsApp | null = null;
  private lockManager: FileLockManager | null = null;
  private snapshotManager: SnapshotManager | null = null;
  private folderSyncEngine: FolderSyncEngine | null = null;
  private docsSyncEngine: DocsSyncEngine | null = null;
  private webrtcTransport: WebRtcP2pTransport | null = null;
  private transferEngine: SpaceFileTransferEngine | null = null;
  private unsubs: Array<() => void> = [];

  private storeLock: Promise<unknown> = Promise.resolve();
  private syncRpcInFlight = false;
  private cycleRunning = false;
  private cycleQueued = false;
  private mirroring = false;
  private started = false;
  private closed = false;

  constructor(options: SpaceSyncSessionOptions) {
    this.options = options;
    this.spaceDid = options.spaceDid;
    this.label = options.label;
    this.kind = options.kind;
  }

  public get client(): SpaceClient | null {
    return this.spaceClient;
  }

  public get files(): FilesApp | null {
    return this.filesApp;
  }

  public get locks(): FileLockManager | null {
    return this.lockManager;
  }

  public get snapshots(): SnapshotManager | null {
    return this.snapshotManager;
  }

  public get folderSync(): FolderSyncEngine | null {
    return this.folderSyncEngine;
  }

  public get docsSync(): DocsSyncEngine | null {
    return this.docsSyncEngine;
  }

  public async start(): Promise<void> {
    if (this.started || this.closed) {
      return;
    }

    this.storeHandle = createNodeWillowSpaceStore({
      spaceDid: this.spaceDid,
      db: this.options.db,
      payloadsRootDir: this.options.payloadsDir,
      defaultSigner: this.options.actorSign,
    });

    this.spaceClient = new SpaceClient({
      store: this.storeHandle.store,
      actor: this.options.actorSign,
      actorX25519: this.options.actorX25519,
      ...(this.options.historicalEpochKeys
        ? { preloadedEpochKeys: this.options.historicalEpochKeys }
        : {}),
    });

    this.filesApp = new FilesApp({
      space: this.spaceClient,
      appId: DEFAULT_FILES_APP_ID,
    });

    this.lockManager = new FileLockManager({
      space: this.spaceClient,
      deviceLabel: this.options.deviceLabel,
      defaultTtlSeconds: this.options.locksPolicy.defaultTtlSeconds,
    });

    if (this.options.storage instanceof FsFileStorage) {
      this.snapshotManager = new SnapshotManager(
        path.join(this.options.dataDir, 'snapshots'),
        this.options.storage,
      );

      if (this.options.filesFolder.enabled) {
        const effectiveFilesMode = resolveEffectiveSyncMode(
          this.options.filesFolder.syncMode,
          DEFAULT_FILES_APP_ID,
          this.options.actorSign.did,
          this.options.capability,
        );
        if (effectiveFilesMode !== this.options.filesFolder.syncMode) {
          this.options.logger.info(
            `[${this.label}] Read-only file permissions detected; syncing files in "receive-only" mode.`,
          );
        }

        this.folderSyncEngine = new FolderSyncEngine({
          spaceDid: this.spaceDid,
          folderPath: this.options.filesFolder.path,
          syncMode: effectiveFilesMode,
          quotaBytes: this.options.filesQuotaBytes,
          deviceLabel: this.options.deviceLabel,
          filesApp: this.filesApp,
          storage: this.options.storage,
          locks: this.lockManager,
          autoCommitDebounceMs: this.options.locksPolicy.autoCommitDebounceMs,
          onAutoCommit: (rel, changed) => {
            this.options.logger.info(
              changed
                ? `[${this.label}] Auto-committed & re-locked "${rel}".`
                : `[${this.label}] Re-locked unchanged file "${rel}".`,
            );
            void this.pushAndAnnounce();
          },
          onError: (err) => {
            this.options.logger.warn(`[${this.label}] Folder sync error: ${err.message}`);
          },
        });
      }
    }

    if (this.options.docsFolder.enabled) {
      this.docsApp = new DocsApp({
        space: this.spaceClient,
        appId: DEFAULT_DOCS_APP_ID,
      });
      const effectiveDocsMode = resolveEffectiveSyncMode(
        this.options.docsFolder.syncMode,
        DEFAULT_DOCS_APP_ID,
        this.options.actorSign.did,
        this.options.capability,
      );
      this.docsSyncEngine = new DocsSyncEngine({
        folderPath: this.options.docsFolder.path,
        syncMode: effectiveDocsMode,
        quotaBytes: this.options.docsQuotaBytes,
        deviceLabel: this.options.deviceLabel,
        docsApp: this.docsApp,
      });
    }

    // Initial Willow sync (pulls /_meta/control on first boot)
    await this.syncWithServer();
    await this.withStoreLock(() => this.tryLoadState());

    this.unsubs.push(
      this.options.syncTransport.onFrame((frame) => {
        if (this.syncRpcInFlight) {
          return;
        }
        void this.handleIncomingSync(frame);
      }),
    );

    const ephemeral = this.options.ephemeral ?? null;
    let p2pTransport: P2pFileTransport | null = this.options.p2pTransportOverride ?? null;
    if (!p2pTransport && this.options.enableWebRtc && ephemeral) {
      this.webrtcTransport = new WebRtcP2pTransport({
        spaceDid: this.spaceDid,
        ephemeral,
        peerId: `node-${this.options.actorSign.did.slice(-12)}`,
        ...(this.options.iceServers ? { iceServers: this.options.iceServers } : {}),
        rtcPeerConnectionFactory:
          this.options.rtcPeerConnectionFactory ?? createWeriftPeerConnectionFactory(),
      });
      this.webrtcTransport.start();
      p2pTransport = this.webrtcTransport;
    }

    if (p2pTransport && ephemeral) {
      this.transferEngine = new SpaceFileTransferEngine({
        spaceDid: this.spaceDid,
        storage: this.options.storage,
        ephemeral,
        transport: p2pTransport,
      });
      await this.transferEngine.start();

      this.unsubs.push(
        this.transferEngine.onSeedersChange(() => {
          this.scheduleSyncCycle();
        }),
      );
    }

    this.unsubs.push(
      this.filesApp.subscribe((event) => {
        if (event.source === 'remote') {
          this.scheduleSyncCycle();
        }
      }),
    );

    if (this.docsApp) {
      this.unsubs.push(
        this.docsApp.subscribe((event) => {
          if (event.source === 'remote') {
            this.scheduleSyncCycle();
          }
        }),
      );
    }

    this.started = true;
    await this.runSyncCycle();
  }

  private async withStoreLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.storeLock;
    const run = prev.then(fn, fn);
    this.storeLock = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  public async syncWithServer(): Promise<void> {
    if (!this.storeHandle || this.closed) {
      return;
    }
    await this.withStoreLock(async () => {
      if (!this.storeHandle || this.closed) {
        return;
      }
      this.syncRpcInFlight = true;
      try {
        await this.storeHandle.store.sync(this.options.syncTransport);
      } finally {
        this.syncRpcInFlight = false;
      }
    });
  }

  private scheduleSyncCycle(): void {
    if (!this.started || this.closed) {
      return;
    }
    void this.runSyncCycle().catch((err) => {
      this.options.logger.warn(
        `[${this.label}] Sync cycle warning: ${err instanceof Error ? err.message : String(err)}`,
      );
    });
  }

  public async runSyncCycle(): Promise<void> {
    if (this.closed) {
      return;
    }
    if (this.cycleRunning) {
      this.cycleQueued = true;
      return;
    }
    this.cycleRunning = true;
    try {
      do {
        this.cycleQueued = false;
        await this.runSyncCycleOnce();
      } while (this.cycleQueued && !this.closed);
    } finally {
      this.cycleRunning = false;
    }
  }

  private async runSyncCycleOnce(): Promise<void> {
    const ready = await this.withStoreLock(() => this.tryLoadState());
    if (!ready) {
      return;
    }

    let publishedLocalChanges = false;
    const canWriteFiles =
      !this.options.capability ||
      isPathCoveredByCapabilities(`/apps/${DEFAULT_FILES_APP_ID}/probe`, this.options.capability.caps, 'app/write');

    if (this.filesApp && canWriteFiles) {
      const deduped = await this.withStoreLock(() => this.filesApp!.deduplicateFiles());
      if (deduped.removedIds.length > 0) {
        this.options.logger.info(
          `[${this.label}] Collapsed ${deduped.removedIds.length} duplicate file metadata record(s).`,
        );
        publishedLocalChanges = true;
      }
    }

    if (this.folderSyncEngine) {
      const localScan = await this.withStoreLock(() =>
        this.folderSyncEngine!.scanLocalFolder(),
      );
      if (
        localScan.added.length > 0 ||
        localScan.updated.length > 0 ||
        localScan.locallyRemoved.length > 0
      ) {
        publishedLocalChanges = true;
      }
    }

    await this.syncMissingFiles();

    if (this.folderSyncEngine) {
      await this.withStoreLock(() => this.folderSyncEngine!.syncRemoteToLocal());
    }

    if (this.docsSyncEngine) {
      const docLocal = await this.withStoreLock(() =>
        this.docsSyncEngine!.scanLocalFolder(),
      );
      if (
        docLocal.created.length > 0 ||
        docLocal.updated.length > 0 ||
        docLocal.deleted.length > 0
      ) {
        publishedLocalChanges = true;
      }
      await this.withStoreLock(() => this.docsSyncEngine!.syncRemoteToLocal());
    }

    if (this.snapshotManager && this.options.snapshotsPolicy.enabled) {
      const entries = this.folderSyncEngine?.getSnapshotEntries() ?? [];
      if (entries.length > 0) {
        await this.snapshotManager.runScheduledSnapshots({
          spaceDid: this.spaceDid,
          entries,
          policy: this.options.snapshotsPolicy,
        });
      }
      const activeHashes = this.folderSyncEngine
        ? this.folderSyncEngine.getActiveSeedingHashes()
        : new Set((await this.options.storage.listFiles(this.spaceDid)).map((f) => f.sha256));
      const pruned = await this.snapshotManager.pruneBlobsAndSnapshots({
        spaceDid: this.spaceDid,
        activeHashes,
        quotaBytes: this.options.filesQuotaBytes,
      });
      if (pruned.prunedSnapshots.length > 0) {
        this.options.logger.warn(
          `[${this.label}] Pruned ${pruned.prunedSnapshots.length} snapshot(s) due to quota pressure (${pruned.prunedSnapshots.join(', ')}). Increase quota to retain recovery history.`,
        );
      }
    }

    if (publishedLocalChanges) {
      await this.pushAndAnnounce();
    }
  }

  public async syncMissingFiles(): Promise<{ fetched: string[]; skippedQuota: string[] }> {
    const fetched: string[] = [];
    const skippedQuota: string[] = [];
    if (!this.filesApp || !this.transferEngine || this.mirroring || this.closed) {
      return { fetched, skippedQuota };
    }

    this.mirroring = true;
    try {
      const records = await this.withStoreLock(() =>
        this.filesApp!.listFiles({ reverse: false }),
      );
      const seenHashes = new Set<string>();

      for (const record of records) {
        const hash = record.sha256.toLowerCase();
        if (seenHashes.has(hash)) {
          continue;
        }
        seenHashes.add(hash);

        if (await this.options.storage.hasFile(this.spaceDid, hash)) {
          continue;
        }
        if (this.transferEngine.isFetching(hash)) {
          continue;
        }

        const currentUsage = await this.options.storage.getUsageBytes(this.spaceDid);
        if (currentUsage + record.sizeBytes > this.options.filesQuotaBytes) {
          skippedQuota.push(hash);
          this.options.logger.warn(
            `[${this.label}] Skipping "${record.name}" (${record.sizeBytes} B): would exceed quota (${this.options.filesQuotaBytes} B).`,
          );
          continue;
        }

        const seeders = this.transferEngine.getSeedersForHash(hash);
        if (seeders.length === 0 && record.sizeBytes > 0) {
          continue;
        }

        try {
          await this.fetchRecord(record);
          fetched.push(hash);
        } catch (err) {
          this.options.logger.warn(
            `[${this.label}] Failed to fetch "${record.name}" (${hash.slice(0, 12)}): ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    } finally {
      this.mirroring = false;
    }

    return { fetched, skippedQuota };
  }

  private async fetchRecord(record: FileRecord): Promise<void> {
    if (!this.transferEngine) {
      return;
    }
    this.options.logger.info(
      `[${this.label}] Fetching P2P file "${record.name}" (${record.sizeBytes} bytes)...`,
    );
    await this.transferEngine.fetchFile(record);
    this.options.logger.info(
      `[${this.label}] Verified and now seeding "${record.name}" (${record.sha256.slice(0, 12)}).`,
    );
  }

  public async pushAndAnnounce(): Promise<void> {
    if (!this.started || this.closed || !this.storeHandle) {
      return;
    }
    try {
      await this.syncWithServer();
      await this.transferEngine?.announceLocalFiles();
    } catch {
      // Best-effort; next periodic sync will retry
    }
  }

  public async periodicRefresh(): Promise<void> {
    if (!this.started || this.closed) {
      return;
    }
    try {
      await this.syncWithServer();
      await this.runSyncCycle();
      await this.transferEngine?.announceLocalFiles();
    } catch (err) {
      this.options.logger.warn(
        `[${this.label}] Periodic sync warning: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  private async tryLoadState(): Promise<boolean> {
    if (!this.spaceClient) {
      return false;
    }
    try {
      await this.spaceClient.loadState();
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.includes('Control log cannot be empty')) {
        this.options.logger.warn(`[${this.label}] Control log validation error: ${msg}`);
      }
      return false;
    }
  }

  private async handleIncomingSync(frame: Uint8Array): Promise<void> {
    if (!this.started || this.closed || !this.storeHandle) {
      return;
    }
    try {
      if (frame.byteLength > 0) {
        await this.withStoreLock(async () => {
          if (this.storeHandle && !this.closed) {
            await this.storeHandle.store.importArchive(frame, 'remote');
          }
        });
      }
      await this.runSyncCycle();
    } catch (err) {
      this.options.logger.warn(
        `[${this.label}] Sync refresh error: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  public async getStatus(): Promise<SpaceSessionStatus> {
    const localFiles = await this.options.storage.listFiles(this.spaceDid);
    const usedBlobBytes = localFiles.reduce((sum, f) => sum + f.sizeBytes, 0);
    const indexedFiles = this.filesApp
      ? await this.withStoreLock(() => this.filesApp!.listFiles())
      : [];
    const connectedPeerCount =
      this.options.p2pTransportOverride?.getConnectedPeerIds().length ??
      this.webrtcTransport?.getConnectedPeerIds().length ??
      0;
    const snapshotCount = this.snapshotManager
      ? (await this.snapshotManager.listSnapshots(this.spaceDid)).length
      : 0;
    const activeLockCount = this.lockManager
      ? await this.withStoreLock(async () =>
          (await this.tryLoadState()) ? (await this.lockManager!.listActiveLocks()).length : 0,
        )
      : 0;

    return {
      spaceDid: this.spaceDid,
      label: this.label,
      kind: this.kind,
      quotaBytes: this.options.filesQuotaBytes,
      usedBlobBytes,
      localBlobCount: localFiles.length,
      indexedFileCount: indexedFiles.length,
      connectedPeerCount,
      snapshotCount,
      activeLockCount,
    };
  }

  public async stop(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.started = false;

    for (const unsub of this.unsubs) {
      unsub();
    }
    this.unsubs = [];

    this.folderSyncEngine?.close();
    this.folderSyncEngine = null;
    this.docsSyncEngine = null;

    this.transferEngine?.close();
    this.transferEngine = null;

    this.webrtcTransport?.close();
    this.webrtcTransport = null;

    if (this.storeHandle) {
      await this.storeHandle.store.close().catch(() => {});
      this.storeHandle = null;
    }

    this.spaceClient = null;
    this.filesApp = null;
    this.docsApp = null;
    this.lockManager = null;
    this.snapshotManager = null;
  }
}
