import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import type { DocsApp } from '@molecular/app-docs';
import type { FilesApp, LocalFileStorage, P2pFileTransport } from '@molecular/app-files';
import type { SpaceClient } from '@molecular/core';
import {
  type Ed25519KeyPair,
  type EphemeralChannel,
  type SyncTransport,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';
import {
  AuthChallengeResponseSchema,
  AuthVerifyResponseSchema,
  buildAuthChallengeMessage,
  type CompanionNodeStatus,
  NODE_STATUS_APP_ID,
  NODE_STATUS_TOPIC,
  type RtcIceServerConfig,
  type RtcPeerConnectionFactory,
  ShimHttpClient,
  type WebSocketFactory,
  WebSocketRelaySyncShim,
} from '@molecular/shims';

import {
  createDefaultGroupNodeConfig,
  loadNodeConfig,
  type NodeConfig,
  saveNodeConfig,
} from './config.js';
import type { DocsSyncEngine } from './docs-sync.js';
import type { FolderSyncEngine } from './folder-sync.js';
import { FsFileStorage } from './fs-file-storage.js';
import { checkFilePermissionsStrict, detectExternalSyncMarkers } from './fs-safety.js';
import {
  type JoinedGroupCredential,
  loadJoinedGroups,
  resolveGroupActorKeys,
} from './groups-store.js';
import { getKeystorePath, type LoadedNodeIdentity } from './keystore.js';
import type { FileLockManager } from './locks.js';
import type { SnapshotManager } from './snapshots.js';
import { type SpaceSessionStatus, SpaceSyncSession } from './space-session.js';

export interface NodeDaemonLogger {
  info(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

const DEFAULT_LOGGER: NodeDaemonLogger = {
  info: (msg) => console.log(`[molecular-node] ${msg}`),
  warn: (msg) => console.warn(`[molecular-node] WARN: ${msg}`),
  error: (msg) => console.error(`[molecular-node] ERROR: ${msg}`),
};

export interface GroupTransportOverride {
  syncTransport: SyncTransport;
  ephemeral?: EphemeralChannel;
  p2pTransport?: P2pFileTransport;
}

export interface MolecularNodeDaemonOptions {
  dataDir: string;
  identity: LoadedNodeIdentity;
  config?: NodeConfig;
  joinedGroups?: JoinedGroupCredential[];
  quotaBytes?: number;
  enableWebRtc?: boolean;
  iceServers?: RtcIceServerConfig[];
  logger?: NodeDaemonLogger;
  /** Optional dependency overrides for unit tests or custom runtimes. */
  httpClient?: ShimHttpClient;
  webSocketFactory?: WebSocketFactory;
  rtcPeerConnectionFactory?: RtcPeerConnectionFactory;
  fileStorage?: LocalFileStorage;
  /** Optional custom transport/ephemeral injection for headless Habitat tests. */
  syncTransportOverride?: SyncTransport;
  ephemeralOverride?: EphemeralChannel;
  p2pTransportOverride?: P2pFileTransport;
  /** Optional per-group transport overrides for headless multi-space tests. */
  groupTransportOverrides?: Record<string, GroupTransportOverride>;
  /** Periodic sync interval in ms. Default: 30000 (0 disables timer). */
  syncIntervalMs?: number;
}

export interface LocalDaemonRuntimeStatus {
  running: boolean;
  pid?: number;
  startedAt?: string;
  state?: 'online' | 'offline';
  health?: 'ok' | 'degraded';
  healthWarning?: string;
  connectedPeerCount?: number;
  updatedAt?: string;
}

const DAEMON_LOCK_FILENAME = 'daemon.lock';
const DAEMON_STATUS_FILENAME = 'daemon-status.json';

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/**
 * Inspects `<dataDir>/daemon.lock` and `<dataDir>/daemon-status.json` to report
 * whether a `molecular-node start` daemon is currently alive for this data directory.
 */
export async function readLocalDaemonStatus(dataDir: string): Promise<LocalDaemonRuntimeStatus> {
  const resolved = path.resolve(dataDir);
  const lockPath = path.join(resolved, DAEMON_LOCK_FILENAME);
  let lockPid: number | undefined;
  let startedAt: string | undefined;

  try {
    const raw = await fs.readFile(lockPath, 'utf8');
    const parsed = JSON.parse(raw) as { pid?: unknown; startedAt?: unknown };
    if (typeof parsed.pid === 'number' && Number.isInteger(parsed.pid)) {
      lockPid = parsed.pid;
    }
    if (typeof parsed.startedAt === 'string') {
      startedAt = parsed.startedAt;
    }
  } catch {
    return { running: false };
  }

  if (lockPid === undefined || !isProcessAlive(lockPid)) {
    return { running: false };
  }

  const statusPath = path.join(resolved, DAEMON_STATUS_FILENAME);
  try {
    const rawStatus = await fs.readFile(statusPath, 'utf8');
    const parsed = JSON.parse(rawStatus) as {
      pid?: number;
      state?: 'online' | 'offline';
      health?: 'ok' | 'degraded';
      healthWarning?: string;
      connectedPeerCount?: number;
      updatedAt?: string;
    };
    if (parsed.pid === lockPid) {
      return {
        running: true,
        pid: lockPid,
        ...(startedAt ? { startedAt } : {}),
        ...(parsed.state ? { state: parsed.state } : {}),
        ...(parsed.health ? { health: parsed.health } : {}),
        ...(parsed.healthWarning ? { healthWarning: parsed.healthWarning } : {}),
        ...(typeof parsed.connectedPeerCount === 'number'
          ? { connectedPeerCount: parsed.connectedPeerCount }
          : {}),
        ...(parsed.updatedAt ? { updatedAt: parsed.updatedAt } : {}),
      };
    }
  } catch {
    // Status file may not have been written yet during startup
  }

  return {
    running: true,
    pid: lockPid,
    ...(startedAt ? { startedAt } : {}),
  };
}

export interface NodeDaemonStatus {
  running: boolean;
  deviceDid: string;
  deviceLabel: string;
  spaceDid: string;
  serverUrl: string;
  quotaBytes: number;
  usedBlobBytes: number;
  localBlobCount: number;
  indexedFileCount: number;
  connectedPeerCount: number;
  webrtcEnabled: boolean;
  snapshotCount: number;
  activeLockCount: number;
  groupCount: number;
  spaces: SpaceSessionStatus[];
}

function signEd25519(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const pkcs8Der = Buffer.concat([pkcs8Prefix, Buffer.from(privateKey)]);
  const privKeyObj = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  return new Uint8Array(crypto.sign(null, message, privKeyObj));
}

/**
 * Authenticates the paired CLI node against the helper server using its
 * unlinkable `billingAuthKey` via Ed25519 challenge-response.
 */
export async function authenticateNodeWithServer(
  httpClient: ShimHttpClient,
  billingAuthKey: Ed25519KeyPair,
): Promise<{ token: string; accountId: string; expiresAt: string }> {
  const challenge = await httpClient.requestJson(
    'POST',
    '/api/v1/auth/challenge',
    AuthChallengeResponseSchema,
    {
      body: { authDid: billingAuthKey.did },
      authenticated: false,
    },
  );

  const message = buildAuthChallengeMessage(challenge.nonce, challenge.origin);
  const signature = toBase64Url(signEd25519(message, billingAuthKey.privateKey));

  const verified = await httpClient.requestJson(
    'POST',
    '/api/v1/auth/verify',
    AuthVerifyResponseSchema,
    {
      body: {
        authDid: billingAuthKey.did,
        nonce: challenge.nonce,
        signature,
      },
      authenticated: false,
    },
  );

  httpClient.setToken(verified.token);
  return {
    token: verified.token,
    accountId: verified.accountId,
    expiresAt: verified.expiresAt,
  };
}

/**
 * Companion Linux CLI P2P Storage & Sync Node daemon (ADR-005).
 *
 * Orchestrates persistent Willow + WebRTC P2P sync sessions for the user's
 * Habitat Space and all joined Group Spaces.
 */
export class MolecularNodeDaemon {
  private readonly dataDir: string;
  private readonly identity: LoadedNodeIdentity;
  private readonly configOverride?: NodeConfig;
  private readonly joinedGroupsOverride?: JoinedGroupCredential[];
  private readonly quotaBytesOverride?: number;
  private readonly enableWebRtc: boolean;
  private readonly iceServers?: RtcIceServerConfig[];
  private readonly logger: NodeDaemonLogger;
  private readonly syncIntervalMs: number;

  private readonly httpClient: ShimHttpClient;
  private readonly webSocketFactory?: WebSocketFactory;
  private readonly rtcPeerConnectionFactory?: RtcPeerConnectionFactory;
  private readonly storage: LocalFileStorage;
  private readonly syncTransportOverride?: SyncTransport;
  private readonly ephemeralOverride?: EphemeralChannel;
  private readonly p2pTransportOverride?: P2pFileTransport;
  private readonly groupTransportOverrides?: Record<string, GroupTransportOverride>;

  private db: DatabaseSync | null = null;
  private readonly relays: WebSocketRelaySyncShim[] = [];
  private readonly sessions = new Map<string, SpaceSyncSession>();
  private habitatSession: SpaceSyncSession | null = null;
  private habitatEphemeral: EphemeralChannel | null = null;
  private health: 'ok' | 'degraded' = 'ok';
  private healthWarning: string | undefined;
  private syncTimer: ReturnType<typeof setInterval> | null = null;
  private lockHeld = false;
  private running = false;

  constructor(options: MolecularNodeDaemonOptions) {
    this.dataDir = path.resolve(options.dataDir);
    this.identity = options.identity;
    this.configOverride = options.config;
    this.joinedGroupsOverride = options.joinedGroups;
    this.quotaBytesOverride = options.quotaBytes;
    this.enableWebRtc = options.enableWebRtc ?? true;
    this.iceServers = options.iceServers;
    this.logger = options.logger ?? DEFAULT_LOGGER;
    this.syncIntervalMs = options.syncIntervalMs ?? 30_000;
    this.httpClient =
      options.httpClient ?? new ShimHttpClient({ baseUrl: options.identity.serverUrl });
    this.webSocketFactory = options.webSocketFactory;
    this.rtcPeerConnectionFactory = options.rtcPeerConnectionFactory;
    this.storage = options.fileStorage ?? new FsFileStorage(path.join(this.dataDir, 'blobs'));
    this.syncTransportOverride = options.syncTransportOverride;
    this.ephemeralOverride = options.ephemeralOverride;
    this.p2pTransportOverride = options.p2pTransportOverride;
    this.groupTransportOverrides = options.groupTransportOverrides;
  }

  public get fileStorage(): LocalFileStorage {
    return this.storage;
  }

  public get client(): SpaceClient | null {
    return this.habitatSession?.client ?? null;
  }

  public get files(): FilesApp | null {
    return this.habitatSession?.files ?? null;
  }

  public get locks(): FileLockManager | null {
    return this.habitatSession?.locks ?? null;
  }

  public get snapshots(): SnapshotManager | null {
    return this.habitatSession?.snapshots ?? null;
  }

  public get folderSync(): FolderSyncEngine | null {
    return this.habitatSession?.folderSync ?? null;
  }

  public get docsSync(): DocsSyncEngine | null {
    return this.habitatSession?.docsSync ?? null;
  }

  public getSession(spaceDid: string): SpaceSyncSession | null {
    return this.sessions.get(spaceDid) ?? null;
  }

  public getSessions(): SpaceSyncSession[] {
    return [...this.sessions.values()];
  }

  public async start(): Promise<void> {
    if (this.running) {
      return;
    }

    await fs.mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    await this.acquireDaemonLock();
    try {
      await this.startInner();
    } catch (err) {
      await this.cleanupFailedStart();
      throw err;
    }
  }

  private async acquireDaemonLock(): Promise<void> {
    const lockPath = path.join(this.dataDir, DAEMON_LOCK_FILENAME);
    const payload = `${JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() })}\n`;

    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const handle = await fs.open(lockPath, 'wx', 0o600);
        try {
          await handle.writeFile(payload, 'utf8');
        } finally {
          await handle.close();
        }
        this.lockHeld = true;
        return;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') {
          throw err;
        }
        let existingPid: number | undefined;
        try {
          const raw = await fs.readFile(lockPath, 'utf8');
          const parsed = JSON.parse(raw) as { pid?: unknown };
          if (typeof parsed.pid === 'number' && Number.isInteger(parsed.pid)) {
            existingPid = parsed.pid;
          }
        } catch {
          // Corrupted lockfile; treat as stale
        }
        if (existingPid !== undefined && isProcessAlive(existingPid)) {
          throw new Error(
            `Another molecular-node daemon is already running for "${this.dataDir}" (PID ${existingPid}).`,
          );
        }
        // Stale lock from a crashed process — remove and retry once
        await fs.unlink(lockPath).catch(() => {});
      }
    }
    throw new Error(`Failed to acquire daemon lock at "${lockPath}".`);
  }

  private async releaseDaemonLock(): Promise<void> {
    if (!this.lockHeld) {
      return;
    }
    this.lockHeld = false;
    await fs.unlink(path.join(this.dataDir, DAEMON_LOCK_FILENAME)).catch(() => {});
    await fs.unlink(path.join(this.dataDir, DAEMON_STATUS_FILENAME)).catch(() => {});
  }

  private async writeLocalStatusFile(
    state: 'online' | 'offline',
    connectedPeerCount: number,
  ): Promise<void> {
    if (!this.lockHeld) {
      return;
    }
    const statusPath = path.join(this.dataDir, DAEMON_STATUS_FILENAME);
    const tmpPath = `${statusPath}.${crypto.randomUUID().slice(0, 8)}.tmp`;
    const body = {
      pid: process.pid,
      state,
      health: this.health,
      ...(this.healthWarning ? { healthWarning: this.healthWarning } : {}),
      connectedPeerCount,
      updatedAt: new Date().toISOString(),
    };
    try {
      await fs.writeFile(tmpPath, `${JSON.stringify(body, null, 2)}\n`, { mode: 0o600 });
      await fs.rename(tmpPath, statusPath);
    } catch {
      await fs.unlink(tmpPath).catch(() => {});
    }
  }

  private async cleanupFailedStart(): Promise<void> {
    for (const session of this.sessions.values()) {
      await session.stop().catch(() => {});
    }
    this.sessions.clear();
    this.habitatSession = null;
    this.habitatEphemeral = null;
    for (const relay of this.relays) {
      await relay.disconnect().catch(() => {});
    }
    this.relays.length = 0;
    if (this.db) {
      try {
        this.db.close();
      } catch {
        // ignore
      }
      this.db = null;
    }
    await this.releaseDaemonLock();
  }

  private async startInner(): Promise<void> {
    await this.checkLocalSafety();
    await this.checkLowDiskSpace();
    let activeConfig = this.configOverride ?? (await loadNodeConfig(this.dataDir));
    const joinedGroups = this.joinedGroupsOverride ?? (await loadJoinedGroups(this.dataDir));

    // Ensure every joined Group Space has a default config entry
    let configDirty = false;
    for (const g of joinedGroups) {
      if (!activeConfig.groups[g.spaceDid]) {
        activeConfig.groups[g.spaceDid] = createDefaultGroupNodeConfig(
          activeConfig.syncRootDir,
          g.spaceDid,
          g.label,
        );
        configDirty = true;
      }
    }
    if (configDirty && !this.configOverride) {
      await saveNodeConfig(this.dataDir, activeConfig);
    }

    await this.warnIfExternalSyncFolders(activeConfig);

    const habitatQuotaBytes =
      this.quotaBytesOverride ??
      this.configOverride?.habitat.quotas.filesBytes ??
      activeConfig.habitat.quotas.filesBytes;

    if (this.storage instanceof FsFileStorage) {
      const cleanedTmp = await this.storage.cleanupStaleTempFiles().catch(() => 0);
      if (cleanedTmp > 0) {
        this.logger.warn(
          `Cleaned up ${cleanedTmp} orphaned temporary blob file(s) from an interrupted write.`,
        );
      }
    }

    const dbPath = path.join(this.dataDir, 'willow.db');
    const payloadsDir = path.join(this.dataDir, 'payloads');
    this.db = await this.openCheckedDatabase(dbPath);

    // 1. Start Habitat session
    let habitatSyncTx: SyncTransport;
    let habitatEphemeral: EphemeralChannel | null = this.ephemeralOverride ?? null;

    if (this.syncTransportOverride) {
      habitatSyncTx = this.syncTransportOverride;
    } else if (this.identity.capability) {
      const relay = new WebSocketRelaySyncShim({
        httpClient: this.httpClient,
        ...(this.webSocketFactory ? { webSocketFactory: this.webSocketFactory } : {}),
      });
      this.relays.push(relay);
      habitatSyncTx = await relay.connectWithCapability({
        spaceDid: this.identity.spaceDid,
        capability: this.identity.capability,
        actor: this.identity.deviceSign,
      });
      habitatEphemeral = relay.createEphemeralChannel(this.identity.spaceDid);
    } else if (this.identity.billingAuthKey) {
      this.logger.warn(
        'Keystore uses legacy full-access Habitat auth without a scoped UCAN. Re-pair this node to restrict it to read-only website/inbox + write files/docs.',
      );
      await authenticateNodeWithServer(this.httpClient, this.identity.billingAuthKey);
      const relay = new WebSocketRelaySyncShim({
        httpClient: this.httpClient,
        ...(this.webSocketFactory ? { webSocketFactory: this.webSocketFactory } : {}),
      });
      this.relays.push(relay);
      habitatSyncTx = await relay.connect([this.identity.spaceDid]);
      habitatEphemeral = relay.createEphemeralChannel(this.identity.spaceDid);
    } else {
      throw new Error('Node keystore has neither a scoped capability nor a billingAuthKey.');
    }
    this.habitatEphemeral = habitatEphemeral;

    this.habitatSession = new SpaceSyncSession({
      dataDir: this.dataDir,
      db: this.db,
      payloadsDir,
      spaceDid: this.identity.spaceDid,
      label: this.identity.subdomain ? `@${this.identity.subdomain}` : 'Habitat',
      kind: 'homestead',
      actorSign: this.identity.deviceSign,
      actorX25519: this.identity.deviceX25519,
      deviceLabel: this.identity.deviceLabel,
      historicalEpochKeys: this.identity.historicalEpochKeys,
      ...(this.identity.capability ? { capability: this.identity.capability } : {}),
      filesQuotaBytes: habitatQuotaBytes,
      docsQuotaBytes: activeConfig.habitat.quotas.docsBytes,
      filesFolder: activeConfig.habitat.folders.files,
      docsFolder: activeConfig.habitat.folders.docs,
      snapshotsPolicy: activeConfig.snapshots,
      locksPolicy: activeConfig.locks,
      storage: this.storage,
      syncTransport: habitatSyncTx,
      ephemeral: habitatEphemeral,
      enableWebRtc: this.enableWebRtc,
      iceServers: this.iceServers,
      rtcPeerConnectionFactory: this.rtcPeerConnectionFactory,
      p2pTransportOverride: this.p2pTransportOverride,
      logger: this.logger,
    });

    this.sessions.set(this.identity.spaceDid, this.habitatSession);
    await this.habitatSession.start();

    // 2. Start joined & enabled Group Space sessions
    for (const group of joinedGroups) {
      const groupCfg = activeConfig.groups[group.spaceDid];
      if (!groupCfg || !groupCfg.enabled) {
        continue;
      }

      try {
        const resolved = resolveGroupActorKeys(
          group,
          this.identity.deviceSign,
          this.identity.deviceX25519,
        );
        const override = this.groupTransportOverrides?.[group.spaceDid];

        let groupSyncTx: SyncTransport;
        let groupEphemeral: EphemeralChannel | null = override?.ephemeral ?? null;

        if (override) {
          groupSyncTx = override.syncTransport;
        } else {
          const groupRelay = new WebSocketRelaySyncShim({
            httpClient: this.httpClient,
            ...(this.webSocketFactory ? { webSocketFactory: this.webSocketFactory } : {}),
          });
          this.relays.push(groupRelay);
          groupSyncTx = await groupRelay.connectWithCapability({
            spaceDid: group.spaceDid,
            capability: resolved.capability,
            actor: resolved.actorSign,
          });
          groupEphemeral = groupRelay.createEphemeralChannel(group.spaceDid);
        }

        const groupSession = new SpaceSyncSession({
          dataDir: this.dataDir,
          db: this.db,
          payloadsDir,
          spaceDid: group.spaceDid,
          label: groupCfg.label,
          kind: 'group',
          actorSign: resolved.actorSign,
          actorX25519: resolved.actorX25519,
          deviceLabel: this.identity.deviceLabel,
          ...(resolved.historicalEpochKeys
            ? { historicalEpochKeys: resolved.historicalEpochKeys }
            : {}),
          capability: resolved.capability,
          filesQuotaBytes: groupCfg.quotas.filesBytes,
          docsQuotaBytes: groupCfg.quotas.docsBytes,
          filesFolder: groupCfg.folders.files,
          docsFolder: groupCfg.folders.docs,
          snapshotsPolicy: activeConfig.snapshots,
          locksPolicy: activeConfig.locks,
          storage: this.storage,
          syncTransport: groupSyncTx,
          ephemeral: groupEphemeral,
          enableWebRtc: this.enableWebRtc,
          iceServers: this.iceServers,
          rtcPeerConnectionFactory: this.rtcPeerConnectionFactory,
          p2pTransportOverride: override?.p2pTransport,
          logger: this.logger,
        });

        this.sessions.set(group.spaceDid, groupSession);
        await groupSession.start();
        this.logger.info(
          `Syncing Group "${groupCfg.label}" (${group.spaceDid}) -> ${groupCfg.folders.files.path}`,
        );
      } catch (err) {
        this.logger.warn(
          `Failed to start Group "${group.label}" (${group.spaceDid}): ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    if (this.syncIntervalMs > 0) {
      this.syncTimer = setInterval(() => {
        void this.periodicSync();
      }, this.syncIntervalMs);
    }

    this.running = true;
    await this.publishNodeStatus('online', true);
    this.logger.info(
      `Started node "${this.identity.deviceLabel}" (${this.identity.deviceSign.did}) syncing ${this.sessions.size} Space(s).`,
    );
  }

  private async openCheckedDatabase(dbPath: string): Promise<DatabaseSync> {
    const openFresh = () => {
      const conn = new DatabaseSync(dbPath);
      conn.exec('PRAGMA journal_mode = WAL;');
      conn.exec('PRAGMA synchronous = NORMAL;');
      conn.exec('PRAGMA busy_timeout = 5000;');
      return conn;
    };

    let db: DatabaseSync | null = null;
    try {
      db = openFresh();
      const row = db.prepare('PRAGMA quick_check;').get() as { quick_check?: string } | undefined;
      if (row?.quick_check !== 'ok') {
        throw new Error(`SQLite quick_check returned "${row?.quick_check ?? 'unknown'}".`);
      }
      return db;
    } catch (err) {
      try {
        db?.close();
      } catch {
        // ignore
      }
      const suffix = new Date().toISOString().replace(/[:.]/g, '-');
      const quarantinePath = `${dbPath}.corrupt.${suffix}`;
      await fs.rename(dbPath, quarantinePath).catch(() => {});
      await fs.unlink(`${dbPath}-wal`).catch(() => {});
      await fs.unlink(`${dbPath}-shm`).catch(() => {});
      this.health = 'degraded';
      this.healthWarning =
        'Local metadata database was corrupted and rebuilt from server sync. Run "molecular-node verify" to check blobs.';
      this.logger.warn(
        `Corrupted willow.db detected (${err instanceof Error ? err.message : String(err)}); quarantined to ${quarantinePath} and rebuilding from server sync.`,
      );
      return openFresh();
    }
  }

  public async publishNodeStatus(
    state: 'online' | 'offline',
    persistToHabitat: boolean,
  ): Promise<CompanionNodeStatus | null> {
    if (!this.habitatSession) {
      return null;
    }
    try {
      const snapshot = await this.getStatus();
      const spaces = snapshot.spaces.map((s) => ({
        spaceDid: s.spaceDid,
        label: s.label,
        kind: s.kind,
        usedBytes: s.usedBlobBytes,
        quotaBytes: s.quotaBytes,
        blobCount: s.localBlobCount,
        snapshotCount: s.snapshotCount,
      }));
      const payload: CompanionNodeStatus = {
        v: 1,
        deviceDid: this.identity.deviceSign.did,
        deviceLabel: this.identity.deviceLabel,
        state,
        health: this.health,
        ...(this.healthWarning ? { healthWarning: this.healthWarning } : {}),
        lastSeenAt: new Date().toISOString(),
        totalUsedBytes: spaces.reduce((sum, s) => sum + s.usedBytes, 0),
        totalQuotaBytes: spaces.reduce((sum, s) => sum + s.quotaBytes, 0),
        totalBlobCount: spaces.reduce((sum, s) => sum + s.blobCount, 0),
        totalSnapshotCount: spaces.reduce((sum, s) => sum + s.snapshotCount, 0),
        spaces,
      };

      if (this.habitatEphemeral) {
        await this.habitatEphemeral
          .publish(NODE_STATUS_TOPIC, utf8ToBytes(JSON.stringify(payload)))
          .catch(() => {});
      }

      if (persistToHabitat && this.habitatSession.client) {
        await this.habitatSession.client
          .putAppJson(NODE_STATUS_APP_ID, this.identity.deviceSign.did, payload, 'private')
          .catch(() => {});
        await this.habitatSession.pushAndAnnounce().catch(() => {});
      }
      await this.writeLocalStatusFile(state, snapshot.connectedPeerCount);
      return payload;
    } catch {
      return null;
    }
  }

  public async runSyncCycle(): Promise<void> {
    for (const session of this.sessions.values()) {
      await session.runSyncCycle();
    }
  }

  public async syncMissingFiles(): Promise<{ fetched: string[]; skippedQuota: string[] }> {
    const fetched: string[] = [];
    const skippedQuota: string[] = [];
    for (const session of this.sessions.values()) {
      const res = await session.syncMissingFiles();
      fetched.push(...res.fetched);
      skippedQuota.push(...res.skippedQuota);
    }
    return { fetched, skippedQuota };
  }

  private async periodicSync(): Promise<void> {
    if (!this.running) {
      return;
    }
    for (const session of this.sessions.values()) {
      await session.periodicRefresh();
    }
    await this.publishNodeStatus('online', true);
  }

  public async getStatus(): Promise<NodeDaemonStatus> {
    const spaceStatuses: SpaceSessionStatus[] = [];
    for (const session of this.sessions.values()) {
      spaceStatuses.push(await session.getStatus());
    }

    const habitat = spaceStatuses.find((s) => s.spaceDid === this.identity.spaceDid);
    const totalPeers = spaceStatuses.reduce((sum, s) => sum + s.connectedPeerCount, 0);

    return {
      running: this.running,
      deviceDid: this.identity.deviceSign.did,
      deviceLabel: this.identity.deviceLabel,
      spaceDid: this.identity.spaceDid,
      serverUrl: this.identity.serverUrl,
      quotaBytes: habitat?.quotaBytes ?? this.identity.quotaBytes,
      usedBlobBytes: habitat?.usedBlobBytes ?? 0,
      localBlobCount: habitat?.localBlobCount ?? 0,
      indexedFileCount: habitat?.indexedFileCount ?? 0,
      connectedPeerCount: totalPeers,
      webrtcEnabled: this.enableWebRtc,
      snapshotCount: habitat?.snapshotCount ?? 0,
      activeLockCount: habitat?.activeLockCount ?? 0,
      groupCount: Math.max(0, spaceStatuses.length - 1),
      spaces: spaceStatuses,
    };
  }

  public async stop(): Promise<void> {
    if (!this.running && !this.db) {
      return;
    }
    this.running = false;

    if (this.syncTimer) {
      clearInterval(this.syncTimer);
      this.syncTimer = null;
    }

    await this.publishNodeStatus('offline', true);

    for (const session of this.sessions.values()) {
      await session.stop().catch(() => {});
    }
    this.sessions.clear();
    this.habitatSession = null;
    this.habitatEphemeral = null;

    for (const relay of this.relays) {
      await relay.disconnect().catch(() => {});
    }
    this.relays.length = 0;

    if (this.db) {
      try {
        this.db.close();
      } catch {
        // ignore
      }
      this.db = null;
    }

    await this.releaseDaemonLock();
    this.logger.info('Node daemon stopped.');
  }

  private async checkLowDiskSpace(): Promise<void> {
    const LOW_DISK_THRESHOLD_BYTES = 512 * 1024 * 1024; // 512 MiB
    try {
      const stat = await fs.statfs(this.dataDir);
      const freeBytes = Number(stat.bavail) * Number(stat.bsize);
      if (Number.isFinite(freeBytes) && freeBytes < LOW_DISK_THRESHOLD_BYTES) {
        const freeMb = Math.round(freeBytes / (1024 * 1024));
        const msg = `Low free disk space on ${this.dataDir}: ${freeMb} MiB remaining (< 512 MiB).`;
        this.logger.warn(msg);
        if (this.health === 'ok') {
          this.health = 'degraded';
          this.healthWarning = msg;
        }
      }
    } catch {
      // Ignore if fs.statfs is unavailable on this platform/filesystem
    }
  }

  private async checkLocalSafety(): Promise<void> {
    for (const sensitivePath of [
      getKeystorePath(this.dataDir),
      path.join(this.dataDir, 'groups.json'),
    ]) {
      const check = await checkFilePermissionsStrict(sensitivePath).catch(() => ({ ok: true as const }));
      if (!check.ok) {
        this.logger.warn(
          `Sensitive file "${sensitivePath}" has permissive mode ${check.modeOctal}. Restrict it with: chmod 600 "${sensitivePath}"`,
        );
      }
    }
  }

  private async warnIfExternalSyncFolders(config: NodeConfig): Promise<void> {
    const foldersToCheck: string[] = [
      config.syncRootDir,
      config.habitat.folders.files.path,
      config.habitat.folders.docs.path,
    ];
    for (const group of Object.values(config.groups)) {
      if (!group.enabled) continue;
      foldersToCheck.push(group.folders.files.path, group.folders.docs.path);
    }

    const checked = new Set<string>();
    for (const dir of foldersToCheck) {
      const resolved = path.resolve(dir);
      if (checked.has(resolved)) continue;
      checked.add(resolved);
      const markers = await detectExternalSyncMarkers(resolved);
      if (markers.length > 0) {
        this.logger.warn(
          `Folder "${resolved}" contains external sync markers (${markers.join(', ')}). Running multiple sync tools on the same folder can cause file corruption or delete loops.`,
        );
      }
    }
  }
}
