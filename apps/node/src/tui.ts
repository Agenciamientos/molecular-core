import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline/promises';
import type { Readable, Writable } from 'node:stream';

import { renderTerminalQr } from '@molecular/protocol';
import { ShimHttpClient } from '@molecular/shims';

import {
  createDefaultGroupNodeConfig,
  type FolderSyncMode,
  GIB,
  loadNodeConfig,
  MIB,
  type NodeConfig,
  saveNodeConfig,
  setNodeCategoryQuota,
  setNodeFolderMode,
  type StorageCategory,
} from './config.js';
import { type LocalDaemonRuntimeStatus, readLocalDaemonStatus } from './daemon.js';
import { FsFileStorage } from './fs-file-storage.js';
import {
  joinGroupFromInviteInput,
  loadJoinedGroups,
  saveJoinedGroup,
} from './groups-store.js';
import { loadNodeKeystore, saveNodeKeystore } from './keystore.js';
import { createNodePairingSession, runNodeDevicePairing } from './pairing.js';
import { SnapshotManager } from './snapshots.js';

export interface RunNodeTuiOptions {
  dataDir: string;
  passphrase?: string;
  input?: Readable;
  output?: Writable;
  clearScreen?: boolean;
  defaultServerUrl?: string;
  httpClient?: ShimHttpClient;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]!}`;
}

export function parseSizeInput(raw: string): number {
  const trimmed = raw.trim().toLowerCase();
  const match = /^(\d+(?:\.\d+)?)\s*(gb|g|mb|m|kb|k|b)?$/.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid size "${raw}". Examples: 10gb, 512mb, 2.5gb`);
  }
  const value = Number(match[1]);
  const unit = match[2] ?? 'gb';
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error('Size must be greater than 0.');
  }
  if (unit === 'gb' || unit === 'g') return Math.round(value * GIB);
  if (unit === 'mb' || unit === 'm') return Math.round(value * MIB);
  if (unit === 'kb' || unit === 'k') return Math.round(value * 1024);
  return Math.round(value);
}

async function computeFolderUsageBytes(rootDir: string): Promise<number> {
  let entries;
  try {
    entries = await fs.readdir(rootDir, { withFileTypes: true });
  } catch {
    return 0;
  }
  let total = 0;
  for (const entry of entries) {
    if (entry.name.startsWith('.')) {
      continue;
    }
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      total += await computeFolderUsageBytes(full);
    } else if (entry.isFile()) {
      try {
        const stat = await fs.stat(full);
        total += stat.size;
      } catch {
        // Ignore files removed concurrently
      }
    }
  }
  return total;
}

function renderBar(usedBytes: number, limitBytes: number, width = 18): string {
  const ratio = limitBytes > 0 ? Math.min(1, usedBytes / limitBytes) : 0;
  const filled = Math.round(ratio * width);
  return `[${'#'.repeat(filled)}${'-'.repeat(Math.max(0, width - filled))}]`;
}

function renderDashboard(options: {
  config: NodeConfig;
  daemon: LocalDaemonRuntimeStatus;
  deviceLabel: string | null;
  deviceDid: string | null;
  spaceDid: string | null;
  usedFilesBytes: number;
  usedDocsBytes: number;
  groupUsageBytes: Record<string, number>;
  snapshotCount: number;
}): string {
  const {
    config,
    daemon,
    deviceLabel,
    deviceDid,
    spaceDid,
    usedFilesBytes,
    usedDocsBytes,
    groupUsageBytes,
    snapshotCount,
  } = options;
  const lines: string[] = [];
  lines.push('================================================================');
  lines.push('  Molecular Companion Node — Interactive Settings (TUI)');
  lines.push('================================================================');
  const daemonLine = daemon.running
    ? `Running (PID ${daemon.pid}${daemon.health ? `, ${daemon.health}` : ''}${typeof daemon.connectedPeerCount === 'number' ? `, ${daemon.connectedPeerCount} peers` : ''})`
    : 'Stopped';
  lines.push(`  Daemon: ${daemonLine}`);
  if (daemon.running && daemon.healthWarning) {
    lines.push(`  Alert:  ${daemon.healthWarning}`);
  }
  if (deviceDid && spaceDid) {
    lines.push(`  Device: ${deviceLabel ?? 'CLI Node'} (${deviceDid.slice(0, 28)}...)`);
    lines.push(`  Space:  ${spaceDid.slice(0, 34)}...`);
  } else {
    lines.push('  Status: Not paired yet (run "molecular-node pair --url <url>")');
  }
  lines.push(`  Sync Root: ${config.syncRootDir}`);
  lines.push('');
  lines.push('  Habitat Storage Quotas:');
  lines.push(
    `    Files         ${renderBar(usedFilesBytes, config.habitat.quotas.filesBytes)}  ${formatSize(usedFilesBytes)} / ${formatSize(config.habitat.quotas.filesBytes)}  [${config.habitat.folders.files.enabled ? config.habitat.folders.files.syncMode : 'disabled'}]`,
  );
  lines.push(
    `    Docs          ${renderBar(usedDocsBytes, config.habitat.quotas.docsBytes)}  ${formatSize(usedDocsBytes)} / ${formatSize(config.habitat.quotas.docsBytes)}  [${config.habitat.folders.docs.enabled ? config.habitat.folders.docs.syncMode : 'disabled'}]`,
  );

  const groupList = Object.values(config.groups);
  if (groupList.length > 0) {
    lines.push('');
    lines.push(`  Group Spaces (${groupList.length}):`);
    for (const g of groupList) {
      const gUsed = groupUsageBytes[g.spaceDid] ?? 0;
      lines.push(
        `    - ${g.label} (${g.slug})  ${renderBar(gUsed, g.quotas.filesBytes, 12)}  ${formatSize(gUsed)} / ${formatSize(g.quotas.filesBytes)} [${g.folders.files.syncMode}]  Docs: ${formatSize(g.quotas.docsBytes)}`,
      );
    }
  }

  lines.push('');
  lines.push(
    `  Snapshots: ${snapshotCount} stored (retention: ${config.snapshots.retainHourly}h / ${config.snapshots.retainDaily}d / ${config.snapshots.retainWeekly}w)`,
  );
  lines.push('----------------------------------------------------------------');
  lines.push('  [1] Edit Storage Quotas (Files / Docs)');
  lines.push('  [2] Edit Folder Sync Modes (protected / receive-only / two-way)');
  lines.push('  [3] View & Restore Snapshots');
  lines.push('  [g] Join Group Space (1-Click Link / Invite Code / Join Request)');
  lines.push('  [p] Pair / Re-Pair Device (Terminal QR + Link + PIN)');
  lines.push('  [q] Quit');
  lines.push('');
  return lines.join('\n');
}

/**
 * Runs the interactive Terminal UI (TUI) for managing node quotas, folder sync modes,
 * and local snapshots without requiring a browser or web admin server.
 */
export async function runNodeTui(options: RunNodeTuiOptions): Promise<number> {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const write = (text: string) => {
    output.write(`${text}\n`);
  };

  const rl = readline.createInterface({ input, output });
  const lineIterator = rl[Symbol.asyncIterator]();
  const ask = async (prompt: string): Promise<string | null> => {
    output.write(prompt);
    const next = await lineIterator.next();
    if (next.done) {
      return null;
    }
    return next.value;
  };
  try {
    let config = await loadNodeConfig(options.dataDir);
    let identity = await loadNodeKeystore(options.dataDir, { passphrase: options.passphrase });
    const storage = new FsFileStorage(path.join(options.dataDir, 'blobs'));
    const snapshots = new SnapshotManager(path.join(options.dataDir, 'snapshots'), storage);

    let message = '';

    while (true) {
      if (options.clearScreen !== false && output === process.stdout) {
        output.write('\x1Bc');
      }

      const daemon = await readLocalDaemonStatus(options.dataDir);
      const usedFilesBytes = identity
        ? await storage.getUsageBytes(identity.spaceDid)
        : 0;
      const usedDocsBytes = await computeFolderUsageBytes(config.habitat.folders.docs.path);
      const joinedGroups = await loadJoinedGroups(options.dataDir);
      let configDirty = false;
      for (const g of joinedGroups) {
        if (!config.groups[g.spaceDid]) {
          config.groups[g.spaceDid] = createDefaultGroupNodeConfig(
            config.syncRootDir,
            g.spaceDid,
            g.label,
          );
          configDirty = true;
        }
      }
      if (configDirty) {
        await saveNodeConfig(options.dataDir, config);
      }

      const groupUsageBytes: Record<string, number> = {};
      let totalSnapshots = 0;
      for (const g of Object.values(config.groups)) {
        groupUsageBytes[g.spaceDid] = await storage.getUsageBytes(g.spaceDid);
        totalSnapshots += (await snapshots.listSnapshots(g.spaceDid)).length;
      }
      const habitatSnapList = identity ? await snapshots.listSnapshots(identity.spaceDid) : [];
      totalSnapshots += habitatSnapList.length;

      write(
        renderDashboard({
          config,
          daemon,
          deviceLabel: identity?.deviceLabel ?? null,
          deviceDid: identity?.deviceSign.did ?? null,
          spaceDid: identity?.spaceDid ?? null,
          usedFilesBytes,
          usedDocsBytes,
          groupUsageBytes,
          snapshotCount: totalSnapshots,
        }),
      );
      if (message) {
        write(`  > ${message}\n`);
        message = '';
      }

      const rawChoice = await ask('  Select option [1/2/3/g/p/q]: ');
      if (rawChoice === null) {
        break;
      }
      const choice = rawChoice.trim().toLowerCase();

      if (choice === '') {
        continue;
      }

      if (choice === 'q' || choice === 'quit' || choice === 'exit') {
        break;
      }

      if (choice === '1') {
        const groupList = Object.values(config.groups);
        let scope: 'habitat' | string = 'habitat';
        let scopeLabel = 'Habitat';
        if (groupList.length > 0) {
          write('');
          write('  Select Space to edit quotas:');
          write('    [1] Habitat');
          groupList.forEach((g, i) => {
            write(`    [${i + 2}] Group: ${g.label} (${g.slug})`);
          });
          const sChoice = (await ask(`  Space [1-${groupList.length + 1}, Enter for Habitat]: `))?.trim() ?? '1';
          const sNum = sChoice ? Number(sChoice) : 1;
          if (!Number.isInteger(sNum) || sNum < 1 || sNum > groupList.length + 1) {
            message = 'Cancelled.';
            continue;
          }
          if (sNum > 1) {
            const g = groupList[sNum - 2]!;
            scope = g.spaceDid;
            scopeLabel = g.label;
          }
        }

        const categories: StorageCategory[] = ['files', 'docs'];
        const quotasObj =
          scope === 'habitat' ? config.habitat.quotas : config.groups[scope]!.quotas;
        write('');
        write(`  Which ${scopeLabel} category quota to update?`);
        categories.forEach((cat, idx) => {
          const val = quotasObj[`${cat}Bytes` as keyof typeof quotasObj] as number;
          const label = cat[0]!.toUpperCase() + cat.slice(1);
          write(`    [${idx + 1}] ${label.padEnd(12)} (current: ${formatSize(val)})`);
        });
        const catChoice = (await ask(`  Category [1-${categories.length}, Enter to cancel]: `))?.trim() ?? '';
        const catIdx = Number(catChoice) - 1;
        if (!Number.isInteger(catIdx) || catIdx < 0 || catIdx >= categories.length) {
          message = 'Cancelled.';
          continue;
        }
        const category = categories[catIdx]!;
        const sizeRaw = (await ask(`  New limit for ${category} (e.g. 20gb, 512mb): `))?.trim() ?? '';
        if (!sizeRaw) {
          message = 'Cancelled.';
          continue;
        }
        try {
          const bytes = parseSizeInput(sizeRaw);
          config = setNodeCategoryQuota(config, scope, category, bytes);
          await saveNodeConfig(options.dataDir, config);
          message = `Updated ${scopeLabel} ${category} quota to ${formatSize(bytes)}.`;
        } catch (err) {
          message = err instanceof Error ? err.message : String(err);
        }
        continue;
      }

      if (choice === '2') {
        const groupList = Object.values(config.groups);
        let scope: 'habitat' | string = 'habitat';
        let scopeLabel = 'Habitat';
        if (groupList.length > 0) {
          write('');
          write('  Select Space to configure folders:');
          write('    [1] Habitat');
          groupList.forEach((g, i) => {
            write(`    [${i + 2}] Group: ${g.label} (${g.slug})`);
          });
          const sChoice = (await ask(`  Space [1-${groupList.length + 1}, Enter for Habitat]: `))?.trim() ?? '1';
          const sNum = sChoice ? Number(sChoice) : 1;
          if (!Number.isInteger(sNum) || sNum < 1 || sNum > groupList.length + 1) {
            message = 'Cancelled.';
            continue;
          }
          if (sNum > 1) {
            const g = groupList[sNum - 2]!;
            scope = g.spaceDid;
            scopeLabel = g.label;
          }
        }

        const folderCats: readonly StorageCategory[] = ['files', 'docs'];
        const foldersObj =
          scope === 'habitat' ? config.habitat.folders : config.groups[scope]!.folders;
        write('');
        write(`  Which ${scopeLabel} folder to configure?`);
        folderCats.forEach((cat, idx) => {
          const f = foldersObj[cat as keyof typeof foldersObj];
          write(
            `    [${idx + 1}] ${cat.padEnd(6)} (${f.path}) — ${f.enabled ? f.syncMode : 'disabled'}`,
          );
        });
        const fChoice = (await ask(`  Folder [1-${folderCats.length}, Enter to cancel]: `))?.trim() ?? '';
        const fIdx = Number(fChoice) - 1;
        if (!Number.isInteger(fIdx) || fIdx < 0 || fIdx >= folderCats.length) {
          message = 'Cancelled.';
          continue;
        }
        const cat = folderCats[fIdx]!;
        write('  Choose mode:');
        write('    [1] protected    (default: read-only 0444, add-only from OS, unlock to edit)');
        write('    [2] receive-only (backup mirror, ignores local adds/deletes)');
        write('    [3] two-way      (full two-way sync)');
        write('    [4] disable      (pause folder sync)');
        const mChoice = (await ask('  Mode [1-4]: '))?.trim() ?? '';
        const currentFolder = foldersObj[cat as keyof typeof foldersObj];
        const modeMap: Record<string, { mode: FolderSyncMode; enabled: boolean }> = {
          '1': { mode: 'protected', enabled: true },
          '2': { mode: 'receive-only', enabled: true },
          '3': { mode: 'two-way', enabled: true },
          '4': { mode: currentFolder.syncMode, enabled: false },
        };
        const selected = modeMap[mChoice];
        if (!selected) {
          message = 'Cancelled.';
          continue;
        }
        if (selected.enabled && selected.mode === 'two-way') {
          write('  WARNING: two-way mode deletes files from the Space (and all Group members) if deleted locally, and disables 0444 protection.');
          const confirm = (await ask('  Confirm two-way mode? [y/N]: '))?.trim().toLowerCase() ?? '';
          if (confirm !== 'y' && confirm !== 'yes') {
            message = 'Cancelled.';
            continue;
          }
        }
        config = setNodeFolderMode(config, scope, cat, selected.mode, selected.enabled);
        await saveNodeConfig(options.dataDir, config);
        message = selected.enabled
          ? `Set ${scopeLabel} ${cat} folder to "${selected.mode}" mode.`
          : `Disabled ${scopeLabel} ${cat} folder sync.`;
        continue;
      }

      if (choice === '3') {
        if (!identity) {
          message = 'Pair the node first to view or restore snapshots.';
          continue;
        }
        const groupList = Object.values(config.groups);
        let targetSpaceDid = identity.spaceDid;
        let targetFolder = config.habitat.folders.files.path;
        let targetSnapList = habitatSnapList;
        if (groupList.length > 0) {
          write('');
          write('  Select Space to view snapshots:');
          write('    [1] Habitat');
          groupList.forEach((g, i) => {
            write(`    [${i + 2}] Group: ${g.label} (${g.slug})`);
          });
          const spChoice = (await ask(`  Space [1-${groupList.length + 1}, Enter for Habitat]: `))?.trim() ?? '1';
          const spNum = spChoice ? Number(spChoice) : 1;
          if (!Number.isInteger(spNum) || spNum < 1 || spNum > groupList.length + 1) {
            message = 'Cancelled.';
            continue;
          }
          if (spNum > 1) {
            const g = groupList[spNum - 2]!;
            targetSpaceDid = g.spaceDid;
            targetFolder = g.folders.files.path;
            targetSnapList = await snapshots.listSnapshots(g.spaceDid);
          }
        }
        if (targetSnapList.length === 0) {
          message = 'No snapshots stored yet. Run "molecular-node snapshots create" to take one.';
          continue;
        }
        write('');
        write('  Stored Snapshots:');
        targetSnapList.forEach((s, i) => {
          write(`    [${i + 1}] ${s.id} (${s.tier}) — ${s.entries.length} files — ${s.createdAt}`);
        });
        const sChoice = (await ask('  Restore missing files from snapshot # (Enter to go back): '))?.trim() ?? '';
        const sIdx = Number(sChoice) - 1;
        if (!Number.isInteger(sIdx) || sIdx < 0 || sIdx >= targetSnapList.length) {
          message = 'Cancelled.';
          continue;
        }
        const targetSnap = targetSnapList[sIdx]!;
        const res = await snapshots.restoreSnapshot({
          spaceDid: targetSpaceDid,
          snapshotId: targetSnap.id,
          targetFolder,
        });
        message = `Restored ${res.restored.length} file(s) from ${targetSnap.id} (${res.missingBlobs.length} missing blobs).`;
        continue;
      }

      if (choice === 'g' || choice === 'group') {
        if (!identity) {
          message = 'Pair the node first ([p]) before joining a Group Space.';
          continue;
        }
        write('');
        const inviteRaw = (await ask('  Paste Group invite link or code (Enter to cancel): '))?.trim();
        if (!inviteRaw) {
          message = 'Cancelled.';
          continue;
        }
        try {
          const httpClient =
            options.httpClient ?? new ShimHttpClient({ baseUrl: identity.serverUrl });
          const cred = await joinGroupFromInviteInput({
            rawInput: inviteRaw,
            httpClient,
            deviceSign: identity.deviceSign,
            deviceX25519: identity.deviceX25519,
            deviceLabel: identity.deviceLabel,
            onPendingApproval: ({ label }) => {
              write(`  Sent join request for "${label}". Waiting for Steward approval...`);
            },
          });
          await saveJoinedGroup(options.dataDir, cred);
          if (!config.groups[cred.spaceDid]) {
            config.groups[cred.spaceDid] = createDefaultGroupNodeConfig(
              config.syncRootDir,
              cred.spaceDid,
              cred.label,
            );
            await saveNodeConfig(options.dataDir, config);
          }
          message = `Joined Group "${cred.label}" (${cred.role}).`;
        } catch (err) {
          message = `Failed to join Group: ${err instanceof Error ? err.message : String(err)}`;
        }
        continue;
      }

      if (choice === 'p' || choice === 'pair') {
        const defaultUrl =
          options.defaultServerUrl ??
          identity?.serverUrl ??
          process.env.MOLECULAR_SERVER_URL ??
          'https://app.molpub.online';
        write('');
        const enteredUrl = (await ask(`  Server URL [${defaultUrl}]: `))?.trim();
        const serverUrl = enteredUrl || defaultUrl;
        const enteredLabel = (await ask('  Device label (Enter for hostname default): '))?.trim();

        const session = createNodePairingSession({
          serverUrl,
          ...(enteredLabel ? { deviceLabel: enteredLabel } : {}),
        });

        write('');
        try {
          write('  Scan this QR code with your phone (logged in to Molecular):');
          write('');
          write(renderTerminalQr(session.pairingUrl));
          write('');
        } catch {
          // Fall back cleanly if URL exceeds QR v14 capacity
        }
        write('  Or open this link in your browser:');
        write(`    ${session.pairingUrl}`);
        write('');
        write(`  Enter this 6-digit PIN to approve: ${session.pin.slice(0, 3)} ${session.pin.slice(3)}`);
        write('  Waiting for approval (up to 5 minutes)...');

        try {
          const keystoreData = await runNodeDevicePairing({
            session,
            httpClient: options.httpClient,
            quotaBytes: config.habitat.quotas.filesBytes,
          });
          await saveNodeKeystore(options.dataDir, keystoreData, { passphrase: options.passphrase });
          identity = await loadNodeKeystore(options.dataDir, { passphrase: options.passphrase });
          message = `Paired successfully as "${keystoreData.deviceLabel}" (${keystoreData.deviceSign.did}).`;
        } catch (err) {
          message = `Pairing failed: ${err instanceof Error ? err.message : String(err)}`;
        }
        continue;
      }

      message = `Unknown option "${choice}".`;
    }

    return 0;
  } finally {
    rl.close();
  }
}
