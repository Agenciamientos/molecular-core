import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { FeedApp } from '@molecular/app-feed';
import {
  computeSha256Hex,
  DEFAULT_FILES_APP_ID,
  FILE_RECORD_SCHEMA_URI,
  FilesApp,
} from '@molecular/app-files';
import { INBOX_APP_ID, type InboxMessageRecord } from '@molecular/app-inbox';
import { SpaceClient } from '@molecular/core';
import { createNodeWillowSpaceStore } from '@molecular/core/node';
import {
  buildGroupMemberCapabilities,
  generateEd25519KeyPair,
  generateEpochKey,
  generateX25519KeyPair,
  issueCapabilityToken,
  randomBytes,
  toBase64Url,
} from '@molecular/protocol';
import { isCompanionNodeOnline } from '@molecular/shims';
import { afterEach, describe, expect, it } from 'vitest';

import { runNodeCli } from '../src/cli.js';
import { createDefaultNodeConfig, saveNodeConfig } from '../src/config.js';
import { FsFileStorage } from '../src/fs-file-storage.js';
import { saveJoinedGroup } from '../src/groups-store.js';
import { buildKeystoreFromPairing, saveNodeKeystore } from '../src/keystore.js';
import { materializeReadOnlyFile } from '../src/snapshots.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-cli-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

async function seedPairedDir(dataDir: string): Promise<{ spaceDid: string; deviceDid: string }> {
  const deviceSign = generateEd25519KeyPair();
  const deviceX25519 = generateX25519KeyPair();
  const spaceKey = generateEd25519KeyPair();
  const stewardKey = generateEd25519KeyPair();
  const stewardX25519 = generateX25519KeyPair();
  const billingKey = generateEd25519KeyPair();
  const dropboxKey = generateX25519KeyPair();

  const ks = buildKeystoreFromPairing({
    serverUrl: 'https://app.molpub.online',
    appBaseUrl: 'https://app.molpub.online',
    deviceLabel: 'Office Linux Box',
    deviceSign,
    deviceX25519,
    bundle: {
      mode: 'sovereign-local',
      spaceDid: spaceKey.did,
      stewardDid: stewardKey.did,
      stewardX25519PubKey: toBase64Url(stewardX25519.publicKey),
      subdomain: 'office',
      billingAuthPrivateKey: toBase64Url(billingKey.privateKey),
      rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
      dropboxPrivateKey: toBase64Url(dropboxKey.privateKey),
      historicalEpochKeys: { '1': toBase64Url(generateEpochKey()) },
    },
  });
  await saveNodeKeystore(dataDir, ks);
  return { spaceDid: spaceKey.did, deviceDid: deviceSign.did };
}

describe('molecular-node CLI', () => {
  it('prints help text with --help', async () => {
    const out: string[] = [];
    const code = await runNodeCli(['--help'], { stdout: (l) => out.push(l) });
    expect(code).toBe(0);
    expect(out.join('\n')).toContain('molecular-node — Companion Linux CLI');
  });

  it('reports unpaired status cleanly in JSON mode', async () => {
    const dir = await makeTempDir();
    const out: string[] = [];
    const code = await runNodeCli(['status', '--data-dir', dir, '--json'], {
      stdout: (l) => out.push(l),
    });
    expect(code).toBe(0);
    const parsed = JSON.parse(out.join('\n')) as { paired: boolean };
    expect(parsed.paired).toBe(false);
  });

  it('reports paired status, spaces list, and files list accurately', async () => {
    const dir = await makeTempDir();
    const { spaceDid, deviceDid } = await seedPairedDir(dir);

    const storage = new FsFileStorage(path.join(dir, 'blobs'));
    const bytes = new Uint8Array(2048).fill(5);
    const sha256 = await computeSha256Hex(bytes);
    await storage.putFile(spaceDid, sha256, bytes);

    // status --json
    const statusOut: string[] = [];
    expect(
      await runNodeCli(['status', '--data-dir', dir, '--json'], {
        stdout: (l) => statusOut.push(l),
      }),
    ).toBe(0);
    const statusJson = JSON.parse(statusOut.join('\n')) as {
      paired: boolean;
      deviceDid: string;
      spaceDid: string;
      usedBlobBytes: number;
      localBlobCount: number;
    };
    expect(statusJson.paired).toBe(true);
    expect(statusJson.deviceDid).toBe(deviceDid);
    expect(statusJson.spaceDid).toBe(spaceDid);
    expect(statusJson.usedBlobBytes).toBe(2048);
    expect(statusJson.localBlobCount).toBe(1);

    // spaces list --json
    const spacesOut: string[] = [];
    expect(
      await runNodeCli(['spaces', 'list', '--data-dir', dir, '--json'], {
        stdout: (l) => spacesOut.push(l),
      }),
    ).toBe(0);
    const spacesJson = JSON.parse(spacesOut.join('\n')) as {
      spaces: Array<{ spaceDid: string; usedBlobBytes: number }>;
    };
    expect(spacesJson.spaces).toHaveLength(1);
    expect(spacesJson.spaces[0]!.spaceDid).toBe(spaceDid);

    // files list --json
    const filesOut: string[] = [];
    expect(
      await runNodeCli(['files', 'list', '--data-dir', dir, '--json'], {
        stdout: (l) => filesOut.push(l),
      }),
    ).toBe(0);
    const filesJson = JSON.parse(filesOut.join('\n')) as {
      blobs: Array<{ sha256: string; sizeBytes: number }>;
    };
    expect(filesJson.blobs).toEqual([{ sha256, sizeBytes: 2048 }]);
  });

  it('returns exit code 1 when pair is missing --url', async () => {
    const err: string[] = [];
    const code = await runNodeCli(['pair'], {
      env: {},
      stderr: (l) => err.push(l),
    });
    expect(code).toBe(1);
    expect(err.join('\n')).toContain('--url');
  });

  it('supports rename, verify (quarantining corrupt blobs + cleaning .tmp), and stale presence checks', async () => {
    const dir = await makeTempDir();
    const spaceDid = generateEd25519KeyPair().did;
    const ks = buildKeystoreFromPairing({
      serverUrl: 'https://app.molpub.online',
      appBaseUrl: 'https://app.molpub.online',
      deviceLabel: 'Old Box',
      deviceSign: generateEd25519KeyPair(),
      deviceX25519: generateX25519KeyPair(),
      bundle: {
        mode: 'sovereign-local',
        spaceDid,
        stewardDid: generateEd25519KeyPair().did,
        stewardX25519PubKey: toBase64Url(generateX25519KeyPair().publicKey),
        subdomain: 'alice',
        billingAuthPrivateKey: toBase64Url(generateEd25519KeyPair().privateKey),
        rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
        dropboxPrivateKey: toBase64Url(generateX25519KeyPair().privateKey),
        historicalEpochKeys: { '1': toBase64Url(generateEpochKey()) },
      },
    });
    await saveNodeKeystore(dir, ks);

    // Rename device label
    const renameOut: string[] = [];
    expect(
      await runNodeCli(['rename', 'Home', 'NAS', '--data-dir', dir, '--json'], {
        stdout: (l) => renameOut.push(l),
      }),
    ).toBe(0);
    expect(JSON.parse(renameOut.join('\n'))).toMatchObject({
      previousLabel: 'Old Box',
      deviceLabel: 'Home NAS',
    });

    // Seed 1 valid blob, 1 corrupt blob, and 1 stale .tmp file
    const storage = new FsFileStorage(path.join(dir, 'blobs'));
    const goodBytes = new Uint8Array(1024).fill(5);
    const goodHash = await computeSha256Hex(goodBytes);
    await storage.putFile(spaceDid, goodHash, goodBytes);

    const badHash = await computeSha256Hex(new Uint8Array(512).fill(9));
    await storage.putFile(spaceDid, badHash, new Uint8Array(512).fill(1)); // corrupt content!
    await fs.writeFile(path.join(storage.getSpaceDir(spaceDid), 'orphan.tmp'), 'partial');

    const verifyOut: string[] = [];
    const verifyCode = await runNodeCli(['verify', '--data-dir', dir, '--json'], {
      stdout: (l) => verifyOut.push(l),
    });
    expect(verifyCode).toBe(1);
    const report = JSON.parse(verifyOut.join('\n')) as {
      cleanedTmp: number;
      checked: number;
      quarantined: Array<{ sha256: string }>;
    };
    expect(report.cleanedTmp).toBe(1);
    expect(report.checked).toBe(2);
    expect(report.quarantined.map((q) => q.sha256)).toEqual([badHash]);
    expect(await storage.hasFile(spaceDid, goodHash)).toBe(true);
    expect(await storage.hasFile(spaceDid, badHash)).toBe(false);

    // Subsequent verify passes cleanly (exit 0)
    expect(
      await runNodeCli(['verify', '--data-dir', dir, '--json'], {
        stdout: () => {},
      }),
    ).toBe(0);

    // Staleness helper flags crashed nodes after 90s even if last state was 'online'
    const now = Date.now();
    expect(
      isCompanionNodeOnline({ state: 'online', lastSeenAt: new Date(now - 30_000).toISOString() }, now),
    ).toBe(true);
    expect(
      isCompanionNodeOnline({ state: 'online', lastSeenAt: new Date(now - 120_000).toISOString() }, now),
    ).toBe(false);
    expect(
      isCompanionNodeOnline({ state: 'offline', lastSeenAt: new Date(now - 5_000).toISOString() }, now),
    ).toBe(false);
  });

  it('lists and shows synced Habitat Inbox messages and Group Discussion chats read-only', async () => {
    const dir = await makeTempDir();
    const deviceSign = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const spaceKey = generateEd25519KeyPair();
    const stewardKey = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const billingKey = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();
    const groupSpaceKey = generateEd25519KeyPair();

    const db = new DatabaseSync(path.join(dir, 'willow.db'));
    const payloadsDir = path.join(dir, 'payloads');
    const habHandle = createNodeWillowSpaceStore({
      spaceDid: spaceKey.did,
      db,
      payloadsRootDir: payloadsDir,
      defaultSigner: deviceSign,
    });
    const habClient = await SpaceClient.createSpace({
      store: habHandle.store,
      spaceKeyPair: spaceKey,
      initialSteward: deviceSign,
      initialStewardX25519: deviceX25519,
      dropboxKeyPair: dropboxKey,
      initialApps: [
        {
          appId: INBOX_APP_ID,
          schemaUri: 'https://molecular.spec/apps/inbox/message/v1',
          visibility: ['private'],
          allowedRoles: ['steward'],
        },
      ],
    });
    const msg: InboxMessageRecord = {
      id: 'mail-1001',
      threadId: 'thread-1',
      senderDid: null,
      senderName: 'Alice',
      subject: 'Project Check-in',
      body: 'Hello from the storefront!',
      read: false,
      archived: false,
      receivedAt: '2026-12-03T12:00:00.000Z',
    };
    await habClient.putAppJson(INBOX_APP_ID, msg.id, msg, 'private');
    const habEpochs = await habClient.exportUnlockedEpochKeys();
    const encodedHabEpochs: Record<string, string> = {};
    for (const [k, v] of Object.entries(habEpochs)) {
      encodedHabEpochs[k] = toBase64Url(v);
    }
    await habHandle.store.close();

    const grpHandle = createNodeWillowSpaceStore({
      spaceDid: groupSpaceKey.did,
      db,
      payloadsRootDir: payloadsDir,
      defaultSigner: deviceSign,
    });
    const grpClient = await SpaceClient.createSpace({
      store: grpHandle.store,
      spaceKeyPair: groupSpaceKey,
      initialSteward: deviceSign,
      initialStewardX25519: deviceX25519,
      dropboxKeyPair: generateX25519KeyPair(),
      initialApps: [
        {
          appId: 'group-feed',
          schemaUri: 'https://molecular.spec/apps/feed/post/v1',
          visibility: ['private'],
          allowedRoles: ['steward', 'member'],
        },
      ],
    });
    const feed = new FeedApp({ space: grpClient, appId: 'group-feed', mode: 'private' });
    await feed.post({ text: 'Welcome to Study Group!', authorLabel: 'Guillermo' });
    const grpEpochs = await grpClient.exportUnlockedEpochKeys();
    const encodedGrpEpochs: Record<string, string> = {};
    for (const [k, v] of Object.entries(grpEpochs)) {
      encodedGrpEpochs[k] = toBase64Url(v);
    }
    await grpHandle.store.close();
    db.close();

    await saveNodeKeystore(
      dir,
      buildKeystoreFromPairing({
        serverUrl: 'https://app.molpub.online',
        appBaseUrl: 'https://app.molpub.online',
        deviceLabel: 'Reader Node',
        deviceSign,
        deviceX25519,
        bundle: {
          mode: 'sovereign-local',
          spaceDid: spaceKey.did,
          stewardDid: stewardKey.did,
          stewardX25519PubKey: toBase64Url(stewardX25519.publicKey),
          subdomain: 'reader',
          billingAuthPrivateKey: toBase64Url(billingKey.privateKey),
          rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
          dropboxPrivateKey: toBase64Url(dropboxKey.privateKey),
          historicalEpochKeys: encodedHabEpochs,
        },
      }),
    );

    const groupCap = issueCapabilityToken({
      spaceDid: groupSpaceKey.did,
      issuer: deviceSign,
      audienceDid: deviceSign.did,
      caps: buildGroupMemberCapabilities({ memberDid: deviceSign.did, preset: 'contributor' }),
    });
    await saveJoinedGroup(dir, {
      spaceDid: groupSpaceKey.did,
      label: 'Study Group',
      role: 'member',
      actorMode: 'device',
      capability: groupCap,
      joinedAt: new Date().toISOString(),
      historicalEpochKeys: encodedGrpEpochs,
    });

    const inboxListOut: string[] = [];
    expect(
      await runNodeCli(['inbox', 'list', '--data-dir', dir, '--json'], {
        stdout: (l) => inboxListOut.push(l),
      }),
    ).toBe(0);
    const listedMsgs = JSON.parse(inboxListOut.join('\n')) as InboxMessageRecord[];
    expect(listedMsgs).toHaveLength(1);
    expect(listedMsgs[0]!.subject).toBe('Project Check-in');

    const inboxShowOut: string[] = [];
    expect(
      await runNodeCli(['inbox', 'show', 'mail-1001', '--data-dir', dir], {
        stdout: (l) => inboxShowOut.push(l),
      }),
    ).toBe(0);
    expect(inboxShowOut.join('\n')).toContain('Hello from the storefront!');

    const chatsListOut: string[] = [];
    expect(
      await runNodeCli(['chats', 'list', '--data-dir', dir, '--json'], {
        stdout: (l) => chatsListOut.push(l),
      }),
    ).toBe(0);
    const listedGroups = JSON.parse(chatsListOut.join('\n')) as Array<{ label: string; messageCount: number }>;
    expect(listedGroups[0]).toMatchObject({ label: 'Study Group', messageCount: 1 });

    const chatsShowOut: string[] = [];
    expect(
      await runNodeCli(['chats', 'show', 'Study Group', '--data-dir', dir], {
        stdout: (l) => chatsShowOut.push(l),
      }),
    ).toBe(0);
    expect(chatsShowOut.join('\n')).toContain('Welcome to Study Group!');
  });

  it('preserves and commits local edits during unlock -> edit -> lock CLI workflow', async () => {
    const dir = await makeTempDir();
    const syncRoot = path.join(dir, 'sync');
    const cfg = createDefaultNodeConfig(syncRoot);
    await saveNodeConfig(dir, cfg);

    const deviceSign = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const spaceKey = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const db = new DatabaseSync(path.join(dir, 'willow.db'));
    const handle = createNodeWillowSpaceStore({
      spaceDid: spaceKey.did,
      db,
      payloadsRootDir: path.join(dir, 'payloads'),
      defaultSigner: deviceSign,
    });
    const spaceClient = await SpaceClient.createSpace({
      store: handle.store,
      spaceKeyPair: spaceKey,
      initialSteward: deviceSign,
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
    const filesApp = new FilesApp({ space: spaceClient, appId: DEFAULT_FILES_APP_ID });
    const storage = new FsFileStorage(path.join(dir, 'blobs'));
    const originalBytes = new TextEncoder().encode('original-v1');
    const originalSha = await computeSha256Hex(originalBytes);
    await storage.putFile(spaceKey.did, originalSha, originalBytes);
    await filesApp.publishFile({
      name: 'report.txt',
      sizeBytes: originalBytes.byteLength,
      sha256: originalSha,
    });

    const targetPath = path.join(cfg.habitat.folders.files.path, 'report.txt');
    await materializeReadOnlyFile(storage.getBlobPath(spaceKey.did, originalSha), targetPath);

    const epochKeys = await spaceClient.exportUnlockedEpochKeys();
    const encodedEpochs: Record<string, string> = {};
    for (const [k, v] of Object.entries(epochKeys)) {
      encodedEpochs[k] = toBase64Url(v);
    }
    await handle.store.close();
    db.close();

    await saveNodeKeystore(
      dir,
      buildKeystoreFromPairing({
        serverUrl: 'https://app.molpub.online',
        appBaseUrl: 'https://app.molpub.online',
        deviceLabel: 'CLI Edit Box',
        deviceSign,
        deviceX25519,
        bundle: {
          mode: 'sovereign-local',
          spaceDid: spaceKey.did,
          stewardDid: deviceSign.did,
          stewardX25519PubKey: toBase64Url(deviceX25519.publicKey),
          subdomain: 'editor',
          billingAuthPrivateKey: toBase64Url(generateEd25519KeyPair().privateKey),
          rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
          dropboxPrivateKey: toBase64Url(dropboxKey.privateKey),
          historicalEpochKeys: encodedEpochs,
        },
      }),
    );

    // 1. Unlock
    const unlockOut: string[] = [];
    expect(
      await runNodeCli(['unlock', 'report.txt', '--data-dir', dir, '--json'], {
        stdout: (l) => unlockOut.push(l),
      }),
    ).toBe(0);

    // 2. Edit the unlocked file on disk
    await fs.writeFile(targetPath, 'updated-v2-content', 'utf8');

    // 3. Lock (must NOT overwrite the edited file with original-v1!)
    const lockOut: string[] = [];
    expect(
      await runNodeCli(['lock', 'report.txt', '--data-dir', dir, '--json'], {
        stdout: (l) => lockOut.push(l),
      }),
    ).toBe(0);
    const lockResult = JSON.parse(lockOut.join('\n')) as { ok: boolean; changed: boolean };
    expect(lockResult.ok).toBe(true);
    expect(lockResult.changed).toBe(true);

    // Verify disk content is preserved and re-protected (0444)
    expect(await fs.readFile(targetPath, 'utf8')).toBe('updated-v2-content');
    const finalStat = await fs.stat(targetPath);
    expect(finalStat.mode & 0o777).toBe(0o444);
  });
});
