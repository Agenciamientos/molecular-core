#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { FeedApp } from '@molecular/app-feed';
import { DEFAULT_FILES_APP_ID, FilesApp } from '@molecular/app-files';
import { InboxApp } from '@molecular/app-inbox';
import { SpaceClient } from '@molecular/core';
import { createNodeWillowSpaceStore } from '@molecular/core/node';
import { renderTerminalQr, toBase64Url } from '@molecular/protocol';
import { encodeMemberIdentityCard, ShimHttpClient } from '@molecular/shims';

import {
  createDefaultGroupNodeConfig,
  FolderSyncModeSchema,
  GIB,
  loadNodeConfig,
  MIB,
  saveNodeConfig,
  setNodeCategoryQuota,
  setNodeFolderMode,
  StorageCategorySchema,
} from './config.js';
import {
  MolecularNodeDaemon,
  type MolecularNodeDaemonOptions,
  readLocalDaemonStatus,
} from './daemon.js';
import { fileRecordToRelativePath, FolderSyncEngine } from './folder-sync.js';
import { FsFileStorage } from './fs-file-storage.js';
import {
  assertNotRunningAsRoot,
  checkFilePermissionsStrict,
  detectExternalSyncMarkers,
} from './fs-safety.js';
import {
  joinGroupFromInviteInput,
  loadJoinedGroups,
  removeJoinedGroup,
  resolveGroupActorKeys,
  saveJoinedGroup,
} from './groups-store.js';
import {
  DEFAULT_NODE_QUOTA_BYTES,
  getKeystorePath,
  type LoadedNodeIdentity,
  loadNodeKeystore,
  renameNodeKeystore,
  resolveDefaultDataDir,
  saveNodeKeystore,
} from './keystore.js';
import { FileLockManager } from './locks.js';
import { createNodePairingSession, runNodeDevicePairing } from './pairing.js';
import { SnapshotManager, SnapshotTierSchema } from './snapshots.js';
import { runNodeTui } from './tui.js';

export interface NodeCliRuntimeOptions {
  env?: NodeJS.ProcessEnv;
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
  stdin?: Readable;
  tuiOutput?: Writable;
  httpClient?: ShimHttpClient;
  createDaemon?: (options: MolecularNodeDaemonOptions) => MolecularNodeDaemon;
  waitForShutdown?: () => Promise<void>;
}

const HELP_TEXT = `molecular-node — Companion Linux CLI P2P Storage & Sync Node

Usage:
  molecular-node <command> [subcommand] [options]

Global Options:
  --data-dir <dir>         Local node data directory (default: $MOLECULAR_NODE_DATA_DIR or ~/.local/share/molecular-node)
  --passphrase-file <path> Read keystore encryption passphrase from file (or set MOLECULAR_NODE_PASSPHRASE)
  --allow-root             Allow running as root (UID 0) — not recommended
  --json                   Emit raw JSON output
  -h, --help               Show this help message

Commands:
  ui
      Launch the interactive Terminal UI (TUI) to manage quotas, folder sync modes, and snapshots.

  pair --url <serverUrl> [--app-url <webUrl>] [--label <name>] [--quota-gb <n>] [--timeout-sec <n>] [--no-qr] [--encrypt-keystore]
      Pair this node as an authorized device using a terminal QR code, clickable browser link, and 6-digit PIN.

  keystore encrypt|decrypt [--passphrase-file <path>]
      Encrypt an existing plaintext keystore.json at rest (scrypt + AES-256-GCM) or decrypt it back.

  status
      Show local node identity, Space, categorized quotas, and local P2P Disk blob usage.

  rename <newName>
      Update this Companion Node's display label (synced to the Web UI on next start/heartbeat).

  verify
      Verify SHA-256 integrity of all local blobs and quarantine any corrupted files.

  config show
      Display categorized storage quotas and folder sync settings.

  config set-quota --category files|docs (--gb <n> | --mb <n>) [--scope habitat|<spaceDid>]
      Update storage quota for a specific category.

  config set-mode --category files|docs --mode protected|receive-only|two-way [--scope habitat|<spaceDid>] [--enable|--disable] [--yes]
      Update sync mode (default: protected, read-only 0444) for a category folder.

  spaces list
      List all Spaces (Habitat + joined Group Spaces) configured on this node.

  groups list
      List joined Group Spaces and their local sync folders & quotas.

  groups card
      Print this node's Member Card (mol-member:...) for direct Group invitations.

  groups join <inviteUrlOrCode> [--note <text>] [--timeout-sec <n>]
      Join a Group Space via 1-click link (/join#<secret>), mol-invite:..., or public join link (/join#g=...).

  groups remove <spaceDid>
      Stop syncing a Group Space and remove its local credential (leaves local files intact).

  files list [--space <spaceDid>]
      List local P2P Disk blobs currently stored and ready to seed.

  files dedupe [--space <spaceDid>]
      Collapse duplicate (folder, name, sha256) metadata records in the Space.

  snapshots list [--space <spaceDid>]
      List local 1h / 1d / 1w content-addressed snapshots.

  snapshots create [--space <spaceDid>] [--tier hourly|daily|weekly]
      Create a manual content-addressed snapshot of currently synced files.

  snapshots restore <snapshotId> [--space <spaceDid>] [--path <relativePath>] [--overwrite]
      Restore missing (or overwritten) files from a local snapshot as protected (0444) files.

  locks list [--space <spaceDid>]
      List active advisory file checkout locks in this Space.

  unlock <relativePath> [--space <spaceDid>] [--force] [--ttl-sec <n>]
      Acquire an advisory lock on a protected file and make it writable (0644) for editing.

  lock <relativePath> [--space <spaceDid>]
      Commit edits to an unlocked file, re-protect it (0444), and release its advisory lock.

  rm <relativePath> [--space <spaceDid>] [--force]
      Explicitly delete a file from the Space (blob remains in retained snapshots until pruned).

  inbox list [--unread] [--archived] [--limit <n>]
      List synced Habitat Inbox messages from local storage (read-only).

  inbox show <messageId>
      Display a single synced Habitat Inbox message (read-only).

  chats list
      List joined Group Spaces and their local discussion message counts (read-only).

  chats show <spaceDidOrSlug> [--limit <n>]
      Display recent messages from a joined Group Space discussion (read-only).

  start [--quota-gb <n>] [--no-webrtc] [--sync-interval-sec <n>]
      Start the headless P2P sync & seeding daemon (Ctrl+C / SIGTERM to stop).
`;

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let unitIdx = 0;
  while (val >= 1024 && unitIdx < units.length - 1) {
    val /= 1024;
    unitIdx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[unitIdx]!}`;
}

function formatPin(pin: string): string {
  return pin.length === 6 ? `${pin.slice(0, 3)} ${pin.slice(3)}` : pin;
}

function parsePositiveNumber(raw: string | undefined, flagName: string): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) {
    throw new Error(`Invalid value for ${flagName}: "${raw}" (must be a positive number).`);
  }
  return n;
}

function defaultWaitForShutdown(): Promise<void> {
  return new Promise<void>((resolve) => {
    const onSignal = () => {
      process.off('SIGINT', onSignal);
      process.off('SIGTERM', onSignal);
      resolve();
    };
    process.on('SIGINT', onSignal);
    process.on('SIGTERM', onSignal);
  });
}

async function resolveTargetSpaceSpec(
  dataDir: string,
  identity: LoadedNodeIdentity,
  requestedSpaceDid?: string,
) {
  const config = await loadNodeConfig(dataDir);
  const spaceDid = requestedSpaceDid?.trim() || identity.spaceDid;

  if (spaceDid === identity.spaceDid) {
    return {
      config,
      spaceDid,
      actorSign: identity.deviceSign,
      actorX25519: identity.deviceX25519,
      historicalEpochKeys: identity.historicalEpochKeys,
      filesFolderPath: config.habitat.folders.files.path,
      filesSyncMode: config.habitat.folders.files.syncMode,
      filesQuotaBytes: config.habitat.quotas.filesBytes,
    };
  }

  const groups = await loadJoinedGroups(dataDir);
  const groupCred = groups.find((g) => g.spaceDid === spaceDid);
  if (!groupCred) {
    throw new Error(`Space "${spaceDid}" is not joined on this node. Run "molecular-node groups list".`);
  }
  const resolved = resolveGroupActorKeys(groupCred, identity.deviceSign, identity.deviceX25519);
  const groupCfg =
    config.groups[spaceDid] ??
    createDefaultGroupNodeConfig(config.syncRootDir, spaceDid, groupCred.label);

  return {
    config,
    spaceDid,
    actorSign: resolved.actorSign,
    actorX25519: resolved.actorX25519,
    historicalEpochKeys: resolved.historicalEpochKeys,
    filesFolderPath: groupCfg.folders.files.path,
    filesSyncMode: groupCfg.folders.files.syncMode,
    filesQuotaBytes: groupCfg.quotas.filesBytes,
  };
}

async function withLocalSpaceContext<T>(
  dataDir: string,
  identity: LoadedNodeIdentity,
  requestedSpaceDid: string | undefined,
  fn: (ctx: {
    spaceDid: string;
    filesApp: FilesApp;
    locks: FileLockManager;
    storage: FsFileStorage;
    snapshots: SnapshotManager;
    folderSync: FolderSyncEngine;
  }) => Promise<T>,
): Promise<T> {
  const spec = await resolveTargetSpaceSpec(dataDir, identity, requestedSpaceDid);
  const db = new DatabaseSync(path.join(dataDir, 'willow.db'));
  db.exec('PRAGMA busy_timeout = 5000;');
  const handle = createNodeWillowSpaceStore({
    spaceDid: spec.spaceDid,
    db,
    payloadsRootDir: path.join(dataDir, 'payloads'),
    defaultSigner: spec.actorSign,
  });
  try {
    const spaceClient = new SpaceClient({
      store: handle.store,
      actor: spec.actorSign,
      actorX25519: spec.actorX25519,
      ...(spec.historicalEpochKeys ? { preloadedEpochKeys: spec.historicalEpochKeys } : {}),
    });
    await spaceClient.loadState();
    const filesApp = new FilesApp({ space: spaceClient, appId: DEFAULT_FILES_APP_ID });
    const locks = new FileLockManager({
      space: spaceClient,
      deviceLabel: identity.deviceLabel,
      defaultTtlSeconds: spec.config.locks.defaultTtlSeconds,
    });
    const storage = new FsFileStorage(path.join(dataDir, 'blobs'));
    const snapshots = new SnapshotManager(path.join(dataDir, 'snapshots'), storage);
    const folderSync = new FolderSyncEngine({
      spaceDid: spec.spaceDid,
      folderPath: spec.filesFolderPath,
      syncMode: spec.filesSyncMode,
      quotaBytes: spec.filesQuotaBytes,
      deviceLabel: identity.deviceLabel,
      filesApp,
      storage,
      locks,
      autoCommitDebounceMs: spec.config.locks.autoCommitDebounceMs,
    });
    try {
      await folderSync.hydrateTrackedFromRemote();
      return await fn({ spaceDid: spec.spaceDid, filesApp, locks, storage, snapshots, folderSync });
    } finally {
      folderSync.close();
    }
  } finally {
    await handle.store.close().catch(() => {});
    db.close();
  }
}

const GROUP_FEED_APP_ID = 'group-feed' as const;

async function withReadOnlySpaceClient<T>(
  dataDir: string,
  identity: LoadedNodeIdentity,
  requestedSpaceDid: string | undefined,
  fn: (ctx: { spaceDid: string; spaceClient: SpaceClient }) => Promise<T>,
): Promise<T> {
  const spec = await resolveTargetSpaceSpec(dataDir, identity, requestedSpaceDid);
  const db = new DatabaseSync(path.join(dataDir, 'willow.db'));
  db.exec('PRAGMA busy_timeout = 5000;');
  const handle = createNodeWillowSpaceStore({
    spaceDid: spec.spaceDid,
    db,
    payloadsRootDir: path.join(dataDir, 'payloads'),
    defaultSigner: spec.actorSign,
  });
  try {
    const spaceClient = new SpaceClient({
      store: handle.store,
      actor: spec.actorSign,
      actorX25519: spec.actorX25519,
      ...(spec.historicalEpochKeys ? { preloadedEpochKeys: spec.historicalEpochKeys } : {}),
    });
    await spaceClient.loadState();
    return await fn({ spaceDid: spec.spaceDid, spaceClient });
  } finally {
    await handle.store.close().catch(() => {});
    db.close();
  }
}

async function resolveKeystorePassphrase(
  passphraseFile: string | undefined,
  env: NodeJS.ProcessEnv,
  stderr: (line: string) => void,
): Promise<string | undefined> {
  if (passphraseFile) {
    const resolved = path.resolve(passphraseFile);
    const permCheck = await checkFilePermissionsStrict(resolved).catch(() => ({
      ok: true as const,
    }));
    if (!permCheck.ok) {
      stderr(
        `WARN: Passphrase file "${resolved}" has permissive mode ${permCheck.modeOctal}. Restrict it with: chmod 600 "${resolved}"`,
      );
    }
    const raw = await fs.readFile(resolved, 'utf8');
    const trimmed = raw.replace(/\r?\n$/, '');
    if (!trimmed) {
      throw new Error(`Passphrase file "${resolved}" is empty.`);
    }
    return trimmed;
  }
  const fromEnv = env.MOLECULAR_NODE_PASSPHRASE;
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }
  const credDir = env.CREDENTIALS_DIRECTORY?.trim();
  if (credDir) {
    try {
      const credRaw = await fs.readFile(path.join(credDir, 'molecular-passphrase'), 'utf8');
      const trimmed = credRaw.replace(/\r?\n$/, '');
      if (trimmed) {
        return trimmed;
      }
    } catch {
      // Credential file not present
    }
  }
  return undefined;
}

export async function runNodeCli(
  argv: string[],
  runtime: NodeCliRuntimeOptions = {},
): Promise<number> {
  const env = runtime.env ?? process.env;
  const stdout = runtime.stdout ?? ((line: string) => console.log(line));
  const stderr = runtime.stderr ?? ((line: string) => console.error(line));

  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        help: { type: 'boolean', short: 'h', default: false },
        json: { type: 'boolean', default: false },
        'data-dir': { type: 'string' },
        url: { type: 'string' },
        'app-url': { type: 'string' },
        label: { type: 'string' },
        'quota-gb': { type: 'string' },
        'timeout-sec': { type: 'string' },
        'sync-interval-sec': { type: 'string' },
        'no-webrtc': { type: 'boolean', default: false },
        'no-qr': { type: 'boolean', default: false },
        scope: { type: 'string' },
        category: { type: 'string' },
        gb: { type: 'string' },
        mb: { type: 'string' },
        mode: { type: 'string' },
        enable: { type: 'boolean', default: false },
        disable: { type: 'boolean', default: false },
        path: { type: 'string' },
        overwrite: { type: 'boolean', default: false },
        tier: { type: 'string' },
        force: { type: 'boolean', default: false },
        'allow-root': { type: 'boolean', default: false },
        'passphrase-file': { type: 'string' },
        'encrypt-keystore': { type: 'boolean', default: false },
        yes: { type: 'boolean', short: 'y', default: false },
        'ttl-sec': { type: 'string' },
        space: { type: 'string' },
        note: { type: 'string' },
        unread: { type: 'boolean', default: false },
        archived: { type: 'boolean', default: false },
        limit: { type: 'string' },
      },
    });
  } catch (err) {
    stderr(err instanceof Error ? err.message : String(err));
    stderr('Run "molecular-node --help" for usage.');
    return 1;
  }

  const positionals = parsed.positionals;
  const values = parsed.values;

  if (values.help || positionals.length === 0) {
    stdout(HELP_TEXT.trimEnd());
    return 0;
  }

  const dataDir = values['data-dir']
    ? path.resolve(String(values['data-dir']))
    : resolveDefaultDataDir(env);
  const asJson = Boolean(values.json);
  const command = positionals[0];

  try {
    assertNotRunningAsRoot({ allowRoot: Boolean(values['allow-root']), env });
    const permCheck = await checkFilePermissionsStrict(getKeystorePath(dataDir)).catch(() => ({
      ok: true as const,
    }));
    if (!permCheck.ok) {
      stderr(
        `WARN: Keystore "${getKeystorePath(dataDir)}" has permissive mode ${permCheck.modeOctal}. Restrict it with: chmod 600 "${getKeystorePath(dataDir)}"`,
      );
    }
    const passphrase = await resolveKeystorePassphrase(
      values['passphrase-file'] as string | undefined,
      env,
      stderr,
    );

    if (command === 'ui') {
      return await runNodeTui({
        dataDir,
        passphrase,
        input: runtime.stdin,
        output: runtime.tuiOutput,
        clearScreen: !runtime.tuiOutput,
      });
    }

    if (command === 'keystore') {
      const sub = positionals[1];
      if (sub !== 'encrypt' && sub !== 'decrypt') {
        stderr('Usage: molecular-node keystore <encrypt|decrypt> [--passphrase-file <path>]');
        return 1;
      }
      if (!passphrase) {
        stderr('Provide --passphrase-file <path> or set MOLECULAR_NODE_PASSPHRASE.');
        return 1;
      }
      const existing = await loadNodeKeystore(dataDir, { passphrase });
      if (!existing) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      if (sub === 'encrypt') {
        const savedPath = await saveNodeKeystore(dataDir, existing.raw, { passphrase });
        if (asJson) {
          stdout(JSON.stringify({ ok: true, encrypted: true, keystorePath: savedPath }, null, 2));
        } else {
          stdout(`Encrypted keystore at ${savedPath} (scrypt + AES-256-GCM).`);
        }
        return 0;
      }
      const savedPath = await saveNodeKeystore(dataDir, existing.raw);
      if (asJson) {
        stdout(JSON.stringify({ ok: true, encrypted: false, keystorePath: savedPath }, null, 2));
      } else {
        stdout(`Decrypted keystore to plaintext (0600) at ${savedPath}.`);
      }
      return 0;
    }

    if (command === 'config') {
      const sub = positionals[1] ?? 'show';
      let config = await loadNodeConfig(dataDir);

      if (sub === 'show') {
        if (asJson) {
          stdout(JSON.stringify(config, null, 2));
        } else {
          stdout(`Sync Root: ${config.syncRootDir}`);
          stdout('Habitat Quotas:');
          stdout(`  Files:        ${formatBytes(config.habitat.quotas.filesBytes)} [${config.habitat.folders.files.enabled ? config.habitat.folders.files.syncMode : 'disabled'}] -> ${config.habitat.folders.files.path}`);
          stdout(`  Docs:         ${formatBytes(config.habitat.quotas.docsBytes)} [${config.habitat.folders.docs.enabled ? config.habitat.folders.docs.syncMode : 'disabled'}] -> ${config.habitat.folders.docs.path}`);
          stdout(`Snapshots:      ${config.snapshots.retainHourly}h / ${config.snapshots.retainDaily}d / ${config.snapshots.retainWeekly}w`);
        }
        return 0;
      }

      if (sub === 'set-quota') {
        const scope = (values.scope as string | undefined) ?? 'habitat';
        const category = StorageCategorySchema.parse(values.category);
        const gb = parsePositiveNumber(values.gb as string | undefined, '--gb');
        const mb = parsePositiveNumber(values.mb as string | undefined, '--mb');
        if (gb === undefined && mb === undefined) {
          stderr('Specify --gb <n> or --mb <n>.');
          return 1;
        }
        const bytes = gb !== undefined ? Math.round(gb * GIB) : Math.round(mb! * MIB);
        config = setNodeCategoryQuota(config, scope, category, bytes);
        await saveNodeConfig(dataDir, config);
        if (asJson) {
          stdout(JSON.stringify({ ok: true, scope, category, bytes }, null, 2));
        } else {
          stdout(`Updated ${scope} ${category} quota to ${formatBytes(bytes)}.`);
        }
        return 0;
      }

      if (sub === 'set-mode') {
        const scope = (values.scope as string | undefined) ?? 'habitat';
        const rawCat = values.category as string | undefined;
        if (rawCat !== 'files' && rawCat !== 'docs') {
          stderr('Invalid --category: expected files or docs.');
          return 1;
        }
        const syncMode = FolderSyncModeSchema.parse(values.mode);
        if (syncMode === 'two-way' && !values.yes && !values.force) {
          stderr(
            'WARNING: "two-way" mode propagates local deletions to the Space (and all Group members) and disables 0444 read-only protection. Pass --yes to confirm.',
          );
          return 1;
        }
        const enabled = values.disable ? false : values.enable ? true : undefined;
        config = setNodeFolderMode(config, scope, rawCat, syncMode, enabled);
        await saveNodeConfig(dataDir, config);
        if (asJson) {
          stdout(JSON.stringify({ ok: true, scope, category: rawCat, syncMode, enabled }, null, 2));
        } else {
          stdout(`Updated ${scope} ${rawCat} folder mode to "${syncMode}".`);
        }
        return 0;
      }

      stderr(`Unknown config subcommand: "${sub}".`);
      return 1;
    }

    if (command === 'snapshots') {
      const sub = positionals[1] ?? 'list';
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      const spec = await resolveTargetSpaceSpec(
        dataDir,
        identity,
        values.space as string | undefined,
      );
      const storage = new FsFileStorage(path.join(dataDir, 'blobs'));
      const snapshots = new SnapshotManager(path.join(dataDir, 'snapshots'), storage);

      if (sub === 'list') {
        const list = await snapshots.listSnapshots(spec.spaceDid);
        if (asJson) {
          stdout(JSON.stringify({ spaceDid: spec.spaceDid, snapshots: list }, null, 2));
        } else if (list.length === 0) {
          stdout('No snapshots stored yet.');
        } else {
          for (const s of list) {
            stdout(`${s.id}  [${s.tier}]  ${s.entries.length} files  ${s.createdAt}`);
          }
        }
        return 0;
      }

      if (sub === 'create') {
        const tier = SnapshotTierSchema.parse((values.tier as string | undefined) ?? 'hourly');
        const created = await withLocalSpaceContext(
          dataDir,
          identity,
          values.space as string | undefined,
          async ({ spaceDid, filesApp, snapshots: snaps }) => {
            const records = await filesApp.listFiles({ reverse: false });
            const entries = records.map((r) => ({
              relativePath: fileRecordToRelativePath(r),
              sha256: r.sha256,
              sizeBytes: r.sizeBytes,
              fileId: r.id,
            }));
            return snaps.createSnapshot({
              spaceDid,
              tier,
              entries,
            });
          },
        );
        if (asJson) {
          stdout(JSON.stringify({ ok: true, snapshot: created }, null, 2));
        } else {
          stdout(`Created ${created.tier} snapshot ${created.id} (${created.entries.length} files).`);
        }
        return 0;
      }

      if (sub === 'restore') {
        const snapshotId = positionals[2];
        if (!snapshotId) {
          stderr('Missing <snapshotId>. Run "molecular-node snapshots list" to see available IDs.');
          return 1;
        }
        const res = await snapshots.restoreSnapshot({
          spaceDid: spec.spaceDid,
          snapshotId,
          targetFolder: spec.filesFolderPath,
          relativePath: values.path as string | undefined,
          overwrite: Boolean(values.overwrite),
        });
        if (asJson) {
          stdout(JSON.stringify({ ok: true, restored: res.restored, missingBlobs: res.missingBlobs }, null, 2));
        } else {
          stdout(
            `Restored ${res.restored.length} file(s) from ${snapshotId} into ${spec.filesFolderPath} (${res.missingBlobs.length} missing blobs).`,
          );
        }
        return 0;
      }

      stderr(`Unknown snapshots subcommand: "${sub}".`);
      return 1;
    }

    if (command === 'locks') {
      const sub = positionals[1] ?? 'list';
      if (sub !== 'list') {
        stderr(`Unknown locks subcommand: "${sub}". Expected "list".`);
        return 1;
      }
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      const requestedSpace = values.space as string | undefined;
      const result = await withLocalSpaceContext(dataDir, identity, requestedSpace, async ({ spaceDid, locks }) => ({
        spaceDid,
        activeLocks: await locks.listActiveLocks(),
      }));
      if (asJson) {
        stdout(JSON.stringify({ spaceDid: result.spaceDid, locks: result.activeLocks }, null, 2));
      } else if (result.activeLocks.length === 0) {
        stdout('No active file locks.');
      } else {
        for (const l of result.activeLocks) {
          stdout(`${l.relativePath}  held by "${l.deviceLabel}"  until ${l.expiresAt}`);
        }
      }
      return 0;
    }

    if (command === 'unlock') {
      const relPath = positionals[1];
      if (!relPath) {
        stderr('Missing <relativePath>.');
        return 1;
      }
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      const ttlSeconds = parsePositiveNumber(values['ttl-sec'] as string | undefined, '--ttl-sec');
      const unlocked = await withLocalSpaceContext(
        dataDir,
        identity,
        values.space as string | undefined,
        ({ folderSync }) =>
          folderSync.unlockFile(relPath, {
            force: Boolean(values.force),
            ttlSeconds,
            watchForAutoCommit: false,
          }),
      );
      if (asJson) {
        stdout(JSON.stringify({ ok: true, file: unlocked }, null, 2));
      } else {
        stdout(`Unlocked "${unlocked.relativePath}" for editing (0644). Run "molecular-node lock ${unlocked.relativePath}" when finished.`);
      }
      return 0;
    }

    if (command === 'lock') {
      const relPath = positionals[1];
      if (!relPath) {
        stderr('Missing <relativePath>.');
        return 1;
      }
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      const res = await withLocalSpaceContext(
        dataDir,
        identity,
        values.space as string | undefined,
        async ({ folderSync }) => {
          const tracked = folderSync.getTrackedFiles().find((f) => f.relativePath === relPath);
          if (!tracked) {
            throw new Error(`Tracked file "${relPath}" not found.`);
          }
          tracked.unlocked = true;
          return folderSync.commitUnlockedFile(relPath);
        },
      );
      if (asJson) {
        stdout(JSON.stringify({ ok: true, changed: res.changed, file: res.file }, null, 2));
      } else {
        stdout(
          res.changed
            ? `Committed updated "${res.file.relativePath}" (${res.file.sha256.slice(0, 12)}) and re-protected (0444).`
            : `Re-protected unchanged "${res.file.relativePath}" (0444) and released lock.`,
        );
      }
      return 0;
    }

    if (command === 'rm') {
      const relPath = positionals[1];
      if (!relPath) {
        stderr('Missing <relativePath>.');
        return 1;
      }
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      await withLocalSpaceContext(
        dataDir,
        identity,
        values.space as string | undefined,
        ({ folderSync }) => folderSync.deleteSpaceFile(relPath, { force: Boolean(values.force) }),
      );
      if (asJson) {
        stdout(JSON.stringify({ ok: true, deleted: relPath }, null, 2));
      } else {
        stdout(`Deleted "${relPath}" from Space (blob remains in retained snapshots until pruned).`);
      }
      return 0;
    }

    if (command === 'pair') {
      if (values['encrypt-keystore'] && !passphrase) {
        stderr('--encrypt-keystore requires --passphrase-file <path> or MOLECULAR_NODE_PASSPHRASE.');
        return 1;
      }
      const serverUrl = (values.url as string | undefined) ?? env.MOLECULAR_SERVER_URL;
      if (!serverUrl) {
        stderr('Missing required --url <serverUrl> (or $MOLECULAR_SERVER_URL).');
        return 1;
      }
      const appUrl = (values['app-url'] as string | undefined) ?? serverUrl;
      const quotaGb = parsePositiveNumber(values['quota-gb'] as string | undefined, '--quota-gb');
      const quotaBytes =
        quotaGb !== undefined ? Math.round(quotaGb * GIB) : DEFAULT_NODE_QUOTA_BYTES;
      const timeoutSec =
        parsePositiveNumber(values['timeout-sec'] as string | undefined, '--timeout-sec') ?? 300;

      const session = createNodePairingSession({
        serverUrl,
        appBaseUrl: appUrl,
        deviceLabel: values.label as string | undefined,
      });

      if (!asJson) {
        stdout('');
        if (!values['no-qr']) {
          try {
            stdout('Scan this QR code with your phone (logged in to Molecular):');
            stdout('');
            stdout(renderTerminalQr(session.pairingUrl));
            stdout('');
          } catch {
            // Fall back cleanly to URL + code if URL exceeds QR v14 byte limit
          }
        }
        stdout('Or open this link in a browser where you are signed in to Molecular:');
        stdout(`  ${session.pairingUrl}`);
        stdout('');
        stdout('Or paste the pairing code in Settings -> Security -> Pair New Device:');
        stdout(`  ${session.pairingCode}`);
        stdout('');
        stdout(`Enter this 6-digit PIN to approve: ${formatPin(session.pin)}`);
        stdout('');
        stdout(`Waiting for approval (expires in ${Math.round(timeoutSec)}s)...`);
      }

      const keystoreData = await runNodeDevicePairing({
        session,
        httpClient: runtime.httpClient,
        timeoutMs: timeoutSec * 1_000,
        quotaBytes,
      });

      const savedPath = await saveNodeKeystore(dataDir, keystoreData, {
        ...(values['encrypt-keystore'] || passphrase ? { passphrase } : {}),
      });

      if (quotaGb !== undefined) {
        const cfg = await loadNodeConfig(dataDir);
        await saveNodeConfig(dataDir, setNodeCategoryQuota(cfg, 'habitat', 'files', quotaBytes));
      }

      if (asJson) {
        stdout(
          JSON.stringify(
            {
              ok: true,
              deviceDid: keystoreData.deviceSign.did,
              deviceLabel: keystoreData.deviceLabel,
              spaceDid: keystoreData.spaceDid,
              serverUrl: keystoreData.serverUrl,
              keystorePath: savedPath,
            },
            null,
            2,
          ),
        );
      } else {
        stdout(`Paired successfully as "${keystoreData.deviceLabel}" (${keystoreData.deviceSign.did}).`);
        stdout(`Space: ${keystoreData.spaceDid}`);
        stdout(`Saved keystore to ${savedPath}`);
      }
      return 0;
    }

    if (command === 'status') {
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      const config = await loadNodeConfig(dataDir);
      if (!identity) {
        if (asJson) {
          stdout(JSON.stringify({ paired: false, dataDir, keystorePath: getKeystorePath(dataDir), config }, null, 2));
        } else {
          stdout(`Not paired. No keystore found at ${getKeystorePath(dataDir)}.`);
          stdout('Run "molecular-node pair --url <serverUrl>" to pair this node.');
        }
        return 0;
      }

      const storage = new FsFileStorage(path.join(dataDir, 'blobs'));
      const localFiles = await storage.listFiles(identity.spaceDid);
      const usedBytes = localFiles.reduce((sum, f) => sum + f.sizeBytes, 0);

      const joinedGroups = await loadJoinedGroups(dataDir);
      const groupSummaries = [];
      for (const g of joinedGroups) {
        const gCfg =
          config.groups[g.spaceDid] ??
          createDefaultGroupNodeConfig(config.syncRootDir, g.spaceDid, g.label);
        const gBlobs = await storage.listFiles(g.spaceDid);
        const gUsed = gBlobs.reduce((sum, f) => sum + f.sizeBytes, 0);
        groupSummaries.push({
          spaceDid: g.spaceDid,
          label: gCfg.label,
          role: g.role,
          enabled: gCfg.enabled,
          usedBlobBytes: gUsed,
          quotaBytes: gCfg.quotas.filesBytes,
          localBlobCount: gBlobs.length,
          filesFolder: gCfg.folders.files.path,
        });
      }

      const daemonStatus = await readLocalDaemonStatus(dataDir);
      const summary = {
        paired: true,
        daemon: daemonStatus,
        dataDir,
        deviceDid: identity.deviceSign.did,
        deviceLabel: identity.deviceLabel,
        serverUrl: identity.serverUrl,
        spaceDid: identity.spaceDid,
        subdomain: identity.subdomain,
        mode: identity.mode,
        pairedAt: identity.pairedAt,
        quotaBytes: config.habitat.quotas.filesBytes,
        quotas: config.habitat.quotas,
        usedBlobBytes: usedBytes,
        localBlobCount: localFiles.length,
        groups: groupSummaries,
      };

      if (asJson) {
        stdout(JSON.stringify(summary, null, 2));
      } else {
        const daemonLine = daemonStatus.running
          ? `Running (PID ${daemonStatus.pid}${daemonStatus.health ? `, ${daemonStatus.health}` : ''}${typeof daemonStatus.connectedPeerCount === 'number' ? `, ${daemonStatus.connectedPeerCount} peers` : ''})`
          : 'Stopped';
        stdout(`Daemon:       ${daemonLine}`);
        if (daemonStatus.running && daemonStatus.healthWarning) {
          stdout(`Health Warn:  ${daemonStatus.healthWarning}`);
        }
        stdout(`Device:       ${summary.deviceLabel} (${summary.deviceDid})`);
        stdout(`Server:       ${summary.serverUrl}`);
        stdout(`Space:        ${summary.spaceDid}${summary.subdomain ? ` (@${summary.subdomain})` : ''}`);
        stdout(`Files Quota:  ${formatBytes(summary.usedBlobBytes)} / ${formatBytes(summary.quotas.filesBytes)} (${summary.localBlobCount} blobs)`);
        stdout(`Docs Quota:   ${formatBytes(summary.quotas.docsBytes)}`);
        if (groupSummaries.length === 0) {
          stdout('Groups:       none');
        } else {
          stdout(`Groups (${groupSummaries.length}):`);
          for (const g of groupSummaries) {
            const state = g.enabled ? g.role : `${g.role}, paused`;
            stdout(
              `  - ${g.label} [${state}]  ${formatBytes(g.usedBlobBytes)} / ${formatBytes(g.quotaBytes)} (${g.localBlobCount} blobs) -> ${g.filesFolder}`,
            );
          }
        }
        stdout(`Data Dir:     ${summary.dataDir}`);
      }
      return 0;
    }

    if (command === 'spaces') {
      const subcommand = positionals[1] ?? 'list';
      if (subcommand !== 'list') {
        stderr(`Unknown spaces subcommand: "${subcommand}". Expected "list".`);
        return 1;
      }
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      const config = await loadNodeConfig(dataDir);
      const groups = await loadJoinedGroups(dataDir);
      const storage = new FsFileStorage(path.join(dataDir, 'blobs'));
      const usedBytes = await storage.getUsageBytes(identity.spaceDid);
      const spaces: Array<{
        spaceDid: string;
        kind: 'homestead' | 'group';
        label?: string;
        subdomain?: string | null;
        role?: string;
        quotaBytes: number;
        usedBlobBytes: number;
      }> = [
        {
          spaceDid: identity.spaceDid,
          kind: 'homestead',
          subdomain: identity.subdomain,
          quotaBytes: config.habitat.quotas.filesBytes,
          usedBlobBytes: usedBytes,
        },
      ];
      for (const g of groups) {
        const gCfg =
          config.groups[g.spaceDid] ??
          createDefaultGroupNodeConfig(config.syncRootDir, g.spaceDid, g.label);
        const gUsed = await storage.getUsageBytes(g.spaceDid);
        spaces.push({
          spaceDid: g.spaceDid,
          kind: 'group',
          label: gCfg.label,
          role: g.role,
          quotaBytes: gCfg.quotas.filesBytes,
          usedBlobBytes: gUsed,
        });
      }
      if (asJson) {
        stdout(JSON.stringify({ spaces }, null, 2));
      } else {
        for (const s of spaces) {
          const tag = s.kind === 'homestead'
            ? (s.subdomain ? `@${s.subdomain}` : 'Habitat')
            : `${s.label ?? 'Group'} (${s.role ?? 'member'})`;
          stdout(
            `${s.spaceDid}  [${s.kind}]  ${tag}  ${formatBytes(s.usedBlobBytes)} / ${formatBytes(s.quotaBytes)}`,
          );
        }
      }
      return 0;
    }

    if (command === 'groups') {
      const subcommand = positionals[1] ?? 'list';
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }

      if (subcommand === 'card') {
        const card = encodeMemberIdentityCard({
          did: identity.deviceSign.did,
          x25519PubKey: toBase64Url(identity.deviceX25519.publicKey),
          label: identity.deviceLabel,
        });
        if (asJson) {
          stdout(JSON.stringify({ card, did: identity.deviceSign.did, label: identity.deviceLabel }, null, 2));
        } else {
          stdout('Share this Member Card with a Group Steward to receive a direct invite:');
          stdout(`  ${card}`);
        }
        return 0;
      }

      if (subcommand === 'list') {
        const config = await loadNodeConfig(dataDir);
        const groups = await loadJoinedGroups(dataDir);
        const storage = new FsFileStorage(path.join(dataDir, 'blobs'));
        const items = await Promise.all(
          groups.map(async (g) => {
            const cfg =
              config.groups[g.spaceDid] ??
              createDefaultGroupNodeConfig(config.syncRootDir, g.spaceDid, g.label);
            const usedBlobBytes = await storage.getUsageBytes(g.spaceDid);
            return {
              spaceDid: g.spaceDid,
              label: cfg.label,
              role: g.role,
              enabled: cfg.enabled,
              filesFolder: cfg.folders.files.path,
              docsFolder: cfg.folders.docs.path,
              filesQuotaBytes: cfg.quotas.filesBytes,
              usedBlobBytes,
              joinedAt: g.joinedAt,
            };
          }),
        );
        if (asJson) {
          stdout(JSON.stringify({ groups: items }, null, 2));
        } else if (items.length === 0) {
          stdout('No Group Spaces joined yet.');
          stdout('Run "molecular-node groups join <inviteUrlOrCode>" to add a Group Space.');
        } else {
          for (const item of items) {
            stdout(
              `${item.label} (${item.spaceDid})  [${item.role}]  ${formatBytes(item.usedBlobBytes)} / ${formatBytes(item.filesQuotaBytes)}  -> ${item.filesFolder}`,
            );
          }
        }
        return 0;
      }

      if (subcommand === 'join') {
        const inviteInput = positionals[2];
        if (!inviteInput) {
          stderr('Missing <inviteUrlOrCode>. Pass a /join#<secret> link, mol-invite:..., or /join#g=... link.');
          return 1;
        }
        const timeoutSec =
          parsePositiveNumber(values['timeout-sec'] as string | undefined, '--timeout-sec') ?? 300;
        const httpClient =
          runtime.httpClient ?? new ShimHttpClient({ baseUrl: identity.serverUrl });

        const credential = await joinGroupFromInviteInput({
          rawInput: inviteInput,
          httpClient,
          deviceSign: identity.deviceSign,
          deviceX25519: identity.deviceX25519,
          deviceLabel: identity.deviceLabel,
          note: values.note as string | undefined,
          timeoutMs: timeoutSec * 1_000,
          onPendingApproval: ({ label }) => {
            if (!asJson) {
              stdout(`Submitted join request for "${label}". Waiting for Steward approval...`);
            }
          },
        });

        await saveJoinedGroup(dataDir, credential);
        const config = await loadNodeConfig(dataDir);
        if (!config.groups[credential.spaceDid]) {
          config.groups[credential.spaceDid] = createDefaultGroupNodeConfig(
            config.syncRootDir,
            credential.spaceDid,
            credential.label,
          );
          await saveNodeConfig(dataDir, config);
        }
        const groupCfg = config.groups[credential.spaceDid]!;

        if (asJson) {
          stdout(JSON.stringify({ ok: true, group: credential, config: groupCfg }, null, 2));
        } else {
          stdout(`Joined Group "${credential.label}" (${credential.spaceDid}) as ${credential.role}.`);
          stdout(`Files folder: ${groupCfg.folders.files.path} [${groupCfg.folders.files.syncMode}]`);
          stdout(`Docs folder:  ${groupCfg.folders.docs.path} [${groupCfg.folders.docs.syncMode}]`);
        }
        return 0;
      }

      if (subcommand === 'remove') {
        const targetSpaceDid = positionals[2];
        if (!targetSpaceDid) {
          stderr('Missing <spaceDid>.');
          return 1;
        }
        const removed = await removeJoinedGroup(dataDir, targetSpaceDid);
        if (!removed) {
          stderr(`Group "${targetSpaceDid}" is not joined on this node.`);
          return 1;
        }
        if (asJson) {
          stdout(JSON.stringify({ ok: true, removed: targetSpaceDid }, null, 2));
        } else {
          stdout(`Removed Group "${targetSpaceDid}" from node sync (local files & blobs left intact).`);
        }
        return 0;
      }

      stderr(`Unknown groups subcommand: "${subcommand}". Expected list, card, join, or remove.`);
      return 1;
    }

    if (command === 'files') {
      const subcommand = positionals[1] ?? 'list';
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }

      if (subcommand === 'dedupe') {
        const deduped = await withLocalSpaceContext(
          dataDir,
          identity,
          values.space as string | undefined,
          ({ filesApp }) => filesApp.deduplicateFiles(),
        );
        if (asJson) {
          stdout(JSON.stringify({ ok: true, ...deduped }, null, 2));
        } else {
          stdout(
            `Deduplicated Space files: removed ${deduped.removedIds.length} duplicate(s), kept ${deduped.keptCount}.`,
          );
        }
        return 0;
      }

      if (subcommand !== 'list') {
        stderr(`Unknown files subcommand: "${subcommand}". Expected "list" or "dedupe".`);
        return 1;
      }
      const spec = await resolveTargetSpaceSpec(
        dataDir,
        identity,
        values.space as string | undefined,
      );
      const storage = new FsFileStorage(path.join(dataDir, 'blobs'));
      const blobs = await storage.listFiles(spec.spaceDid);
      if (asJson) {
        stdout(JSON.stringify({ spaceDid: spec.spaceDid, blobs }, null, 2));
      } else if (blobs.length === 0) {
        stdout('No local P2P Disk blobs stored yet.');
      } else {
        for (const blob of blobs) {
          stdout(`${blob.sha256}  ${formatBytes(blob.sizeBytes)}`);
        }
      }
      return 0;
    }

    if (command === 'rename') {
      const nextLabel = positionals.slice(1).join(' ').trim();
      if (!nextLabel) {
        stderr('Usage: molecular-node rename <newName>');
        return 1;
      }
      const existing = await loadNodeKeystore(dataDir, { passphrase });
      if (!existing) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      const updated = await renameNodeKeystore(dataDir, nextLabel, { passphrase });
      if (asJson) {
        stdout(
          JSON.stringify(
            {
              deviceDid: updated.deviceSign.did,
              previousLabel: existing.deviceLabel,
              deviceLabel: updated.deviceLabel,
            },
            null,
            2,
          ),
        );
      } else {
        stdout(`Renamed Companion Node from "${existing.deviceLabel}" to "${updated.deviceLabel}".`);
        stdout('Restart "molecular-node start" if currently running so the new name broadcasts immediately.');
      }
      return 0;
    }

    if (command === 'verify') {
      const storage = new FsFileStorage(path.join(dataDir, 'blobs'));
      const cleanedTmp = await storage.cleanupStaleTempFiles();
      const report = await storage.verifyAllBlobs();
      if (asJson) {
        stdout(JSON.stringify({ cleanedTmp, ...report }, null, 2));
      } else {
        stdout(`Verified ${report.checked} blob(s).`);
        if (cleanedTmp > 0) {
          stdout(`Cleaned up ${cleanedTmp} orphaned temporary file(s).`);
        }
        if (report.quarantined.length === 0) {
          stdout('All local blobs passed SHA-256 integrity checks.');
        } else {
          stderr(`Quarantined ${report.quarantined.length} corrupted blob(s):`);
          for (const item of report.quarantined) {
            stderr(`  - ${item.sha256} (${item.reason})`);
          }
        }
      }
      return report.quarantined.length > 0 ? 1 : 0;
    }

    if (command === 'inbox') {
      const sub = positionals[1] ?? 'list';
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }

      if (sub === 'list') {
        const limitRaw = parsePositiveNumber(values.limit as string | undefined, '--limit');
        const limit = limitRaw !== undefined ? Math.floor(limitRaw) : 20;
        const messages = await withReadOnlySpaceClient(
          dataDir,
          identity,
          identity.spaceDid,
          async ({ spaceClient }) => {
            const inboxApp = new InboxApp(spaceClient);
            return inboxApp.listMessages({
              unreadOnly: Boolean(values.unread),
              includeArchived: Boolean(values.archived),
            });
          },
        );
        const sliced = messages.slice(0, limit);
        if (asJson) {
          stdout(JSON.stringify(sliced, null, 2));
        } else if (sliced.length === 0) {
          stdout('No synced Inbox messages found in local storage.');
        } else {
          for (const msg of sliced) {
            const state = msg.read ? 'READ  ' : 'UNREAD';
            const sender = msg.author?.handle
              ? `@${msg.author.handle}`
              : msg.senderName || msg.senderDid?.slice(0, 18) || 'Guest';
            stdout(`[${state}] ${msg.id}  ${msg.receivedAt}  ${sender}  —  ${msg.subject}`);
          }
        }
        return 0;
      }

      if (sub === 'show') {
        const messageId = positionals[2];
        if (!messageId) {
          stderr('Usage: molecular-node inbox show <messageId>');
          return 1;
        }
        const msg = await withReadOnlySpaceClient(
          dataDir,
          identity,
          identity.spaceDid,
          async ({ spaceClient }) => {
            const inboxApp = new InboxApp(spaceClient);
            return inboxApp.getMessage(messageId);
          },
        );
        if (!msg) {
          stderr(`Inbox message "${messageId}" not found.`);
          return 1;
        }
        if (asJson) {
          stdout(JSON.stringify(msg, null, 2));
        } else {
          const sender = msg.author?.handle
            ? `@${msg.author.handle}`
            : msg.senderName || msg.senderDid || 'Guest';
          stdout(`ID:       ${msg.id}`);
          stdout(`Subject:  ${msg.subject}`);
          stdout(`From:     ${sender}`);
          stdout(`Received: ${msg.receivedAt}`);
          stdout(`Status:   ${msg.read ? 'read' : 'unread'}${msg.archived ? ' (archived)' : ''}`);
          if (msg.replyTo) {
            stdout(
              `Reply-To: ${msg.replyTo.kind === 'molecular' ? msg.replyTo.spaceDid : msg.replyTo.contact}`,
            );
          }
          stdout('');
          stdout(msg.body);
        }
        return 0;
      }

      stderr(`Unknown inbox subcommand: "${sub}". Expected list or show.`);
      return 1;
    }

    if (command === 'chats') {
      const sub = positionals[1] ?? 'list';
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      const groups = await loadJoinedGroups(dataDir);
      const config = await loadNodeConfig(dataDir);

      if (sub === 'list') {
        const rows: Array<{
          spaceDid: string;
          label: string;
          slug: string;
          messageCount: number;
          lastMessageAt: string | null;
        }> = [];
        for (const g of groups) {
          const cfg = config.groups[g.spaceDid];
          const posts = await withReadOnlySpaceClient(
            dataDir,
            identity,
            g.spaceDid,
            async ({ spaceClient }) => {
              const feed = new FeedApp({
                space: spaceClient,
                appId: GROUP_FEED_APP_ID,
                mode: 'private',
              });
              return feed.listPosts({ reverse: true });
            },
          );
          rows.push({
            spaceDid: g.spaceDid,
            label: g.label,
            slug: cfg?.slug ?? g.label,
            messageCount: posts.length,
            lastMessageAt: posts[0]?.createdAt ?? null,
          });
        }
        if (asJson) {
          stdout(JSON.stringify(rows, null, 2));
        } else if (rows.length === 0) {
          stdout('No joined Group Spaces. Join one with "molecular-node groups join <invite>".');
        } else {
          for (const row of rows) {
            const last = row.lastMessageAt ? `last: ${row.lastMessageAt}` : 'no messages';
            stdout(`${row.label} (${row.slug})  [${row.messageCount} msgs, ${last}]  ${row.spaceDid}`);
          }
        }
        return 0;
      }

      if (sub === 'show') {
        const target = positionals[2];
        if (!target) {
          stderr('Usage: molecular-node chats show <spaceDidOrSlug> [--limit <n>]');
          return 1;
        }
        const matched = groups.find(
          (g) =>
            g.spaceDid === target ||
            config.groups[g.spaceDid]?.slug === target ||
            g.label.toLowerCase() === target.toLowerCase(),
        );
        if (!matched) {
          stderr(`Group Space "${target}" not found. Run "molecular-node chats list".`);
          return 1;
        }
        const limitRaw = parsePositiveNumber(values.limit as string | undefined, '--limit');
        const limit = limitRaw !== undefined ? Math.floor(limitRaw) : 30;
        const posts = await withReadOnlySpaceClient(
          dataDir,
          identity,
          matched.spaceDid,
          async ({ spaceClient }) => {
            const feed = new FeedApp({
              space: spaceClient,
              appId: GROUP_FEED_APP_ID,
              mode: 'private',
            });
            return feed.listPosts({ reverse: true, limit });
          },
        );
        const chronological = [...posts].reverse();
        if (asJson) {
          stdout(JSON.stringify({ spaceDid: matched.spaceDid, label: matched.label, messages: chronological }, null, 2));
        } else if (chronological.length === 0) {
          stdout(`No synced discussion messages in "${matched.label}" yet.`);
        } else {
          stdout(`Group: ${matched.label} (${matched.spaceDid})`);
          stdout('');
          for (const post of chronological) {
            const author = post.author?.handle
              ? `@${post.author.handle}`
              : post.authorLabel || post.authorDid.slice(0, 18);
            const heading = post.title ? `[${post.title}] ` : '';
            stdout(`${post.createdAt}  ${author}: ${heading}${post.text}`);
          }
        }
        return 0;
      }

      stderr(`Unknown chats subcommand: "${sub}". Expected list or show.`);
      return 1;
    }

    if (command === 'start') {
      const identity = await loadNodeKeystore(dataDir, { passphrase });
      if (!identity) {
        stderr('Node is not paired. Run "molecular-node pair --url <serverUrl>" first.');
        return 1;
      }
      const config = await loadNodeConfig(dataDir);
      const quotaGb = parsePositiveNumber(values['quota-gb'] as string | undefined, '--quota-gb');
      const quotaBytes =
        quotaGb !== undefined ? Math.round(quotaGb * GIB) : config.habitat.quotas.filesBytes;
      const syncIntervalSec = parsePositiveNumber(
        values['sync-interval-sec'] as string | undefined,
        '--sync-interval-sec',
      );

      const daemonOptions: MolecularNodeDaemonOptions = {
        dataDir,
        identity,
        quotaBytes,
        enableWebRtc: !values['no-webrtc'],
        ...(syncIntervalSec !== undefined ? { syncIntervalMs: syncIntervalSec * 1_000 } : {}),
        ...(runtime.httpClient ? { httpClient: runtime.httpClient } : {}),
        logger: {
          info: (msg) => stdout(`[molecular-node] ${msg}`),
          warn: (msg) => stderr(`[molecular-node] WARN: ${msg}`),
          error: (msg) => stderr(`[molecular-node] ERROR: ${msg}`),
        },
      };

      const daemon = runtime.createDaemon
        ? runtime.createDaemon(daemonOptions)
        : new MolecularNodeDaemon(daemonOptions);

      await daemon.start();
      const wait = runtime.waitForShutdown ?? defaultWaitForShutdown;
      await wait();
      await daemon.stop();
      return 0;
    }

    stderr(`Unknown command: "${command}".`);
    stderr('Run "molecular-node --help" for usage.');
    return 1;
  } catch (err) {
    stderr(err instanceof Error ? err.message : String(err));
    return 1;
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  runNodeCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    });
}
