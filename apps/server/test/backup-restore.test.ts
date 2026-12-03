import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { AppointmentsApp, BOOKING_REQUEST_SCHEMA_URI } from '@molecular/app-appointments';
import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  sealDropBoxEnvelope,
  type SiteDocument,
  toBase64Url,
} from '@molecular/protocol';
import {
  HttpDropBoxShim,
  HttpMediaShim,
  ShimHttpClient,
  SovereignIdentityShim,
  submitDropBoxEnvelope,
  WebSocketRelaySyncShim,
} from '@molecular/shims';
import sharp from 'sharp';
import { afterEach, describe, expect, it } from 'vitest';

import { createAdminPlugin, runAdminCli } from '../src/admin/index.js';
import {
  createMolecularServer,
  decryptSnapshotEnvelope,
  encryptSnapshotEnvelope,
  isAllowedSnapshotRelativePath,
  LocalDiskObjectStorageAdapter,
  MemoryMailer,
  MemoryPushSender,
  type MolecularServerInstance,
  packSnapshotBundle,
  unpackSnapshotBundle,
} from '../src/index.js';
import { createStorefrontPlugin } from '../src/storefront/index.js';

const ADMIN_TOKEN = 'backup-test-admin-secret-token-2026';

const activeServers: MolecularServerInstance[] = [];
const tempDirs: string[] = [];

afterEach(async () => {
  while (activeServers.length > 0) {
    await activeServers.pop()!.close();
  }
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

async function execCli(args: string[], env: NodeJS.ProcessEnv) {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runAdminCli(args, {
    env,
    stdout: (line) => out.push(line),
    stderr: (line) => err.push(line),
  });
  return { code, stdout: out.join('\n'), stderr: err.join('\n') };
}

describe('Encrypted Cold-Snapshot Crypto & Bundle Validation', () => {
  it('authenticates header + payload with AES-256-GCM and rejects wrong keys, tampering, and disallowed paths', () => {
    const key1 = crypto.randomBytes(32);
    const key2 = crypto.randomBytes(32);

    expect(isAllowedSnapshotRelativePath('control-plane.sqlite')).toBe(true);
    expect(isAllowedSnapshotRelativePath('willow.sqlite')).toBe(true);
    expect(isAllowedSnapshotRelativePath('payloads/space1/abc')).toBe(true);
    expect(isAllowedSnapshotRelativePath('media/space1/img.webp')).toBe(true);
    expect(isAllowedSnapshotRelativePath('.dev-vault-kek')).toBe(false);
    expect(isAllowedSnapshotRelativePath('../control-plane.sqlite')).toBe(false);
    expect(isAllowedSnapshotRelativePath('/etc/passwd')).toBe(false);
    expect(isAllowedSnapshotRelativePath('backups/snap.enc')).toBe(false);

    expect(() =>
      packSnapshotBundle({
        files: [{ relativePath: '.dev-vault-kek', bytes: new Uint8Array([1, 2, 3]) }],
        includesLocalMedia: false,
      }),
    ).toThrow(/Disallowed snapshot file path/);

    const { bundleBytes } = packSnapshotBundle({
      files: [
        { relativePath: 'control-plane.sqlite', bytes: new Uint8Array([10, 20, 30]) },
        { relativePath: 'payloads/sp1/blob', bytes: new Uint8Array([40, 50, 60, 70]) },
      ],
      includesLocalMedia: false,
    });

    const encrypted = encryptSnapshotEnvelope(bundleBytes, key1, 'backup-v1');

    // Valid decrypt + unpack
    const decrypted = decryptSnapshotEnvelope(encrypted, key1);
    expect(decrypted.keyId).toBe('backup-v1');
    const unpacked = unpackSnapshotBundle(decrypted.bundleBytes);
    expect(unpacked.files).toHaveLength(2);
    expect(unpacked.files[0]!.relativePath).toBe('control-plane.sqlite');
    expect(Array.from(unpacked.files[0]!.bytes)).toEqual([10, 20, 30]);

    // Wrong key rejected
    expect(() => decryptSnapshotEnvelope(encrypted, key2)).toThrow(/wrong backup key/i);

    // Tampered ciphertext rejected
    const tamperedCt = encrypted.slice();
    tamperedCt[tamperedCt.length - 1]! ^= 0xff;
    expect(() => decryptSnapshotEnvelope(tamperedCt, key1)).toThrow(/corrupted ciphertext/i);

    // Tampered header keyId (AAD) rejected
    const tamperedHeader = encrypted.slice();
    tamperedHeader[10]! ^= 0x01;
    expect(() => decryptSnapshotEnvelope(tamperedHeader, key1)).toThrow(/corrupted ciphertext/i);

    // Corrupted inner file byte fails SHA-256 verification
    const corruptedBundle = decrypted.bundleBytes.slice();
    corruptedBundle[corruptedBundle.length - 1]! ^= 0x01;
    expect(() => unpackSnapshotBundle(corruptedBundle)).toThrow(/Checksum mismatch/);
  });
});

describe('Encrypted Cold-Snapshot Backup & Full Disaster-Recovery Restore Drill', () => {
  it('backs up a live server (with retention pruning), verifies checksums, restores into a wiped dir with stale WAL cleanup, and boots a working replacement server', async () => {
    const rootTmp = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-backup-drill-'));
    tempDirs.push(rootTmp);

    const dataDir1 = path.join(rootTmp, 'server1-data');
    const backupDir = path.join(rootTmp, 'cold-backups');
    const restoredDir = path.join(rootTmp, 'restored-data');

    const vaultKek = new Uint8Array(crypto.randomBytes(32));
    const backupKey = new Uint8Array(crypto.randomBytes(32));
    const backupKeyB64 = Buffer.from(backupKey).toString('base64url');

    // Place a decoy .dev-vault-kek in dataDir1 to prove secrets are NEVER archived
    await fs.mkdir(dataDir1, { recursive: true });
    await fs.writeFile(path.join(dataDir1, '.dev-vault-kek'), 'must-never-be-backed-up');

    const admin1 = createAdminPlugin();
    const server1 = await createMolecularServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        coreDomain: 'app.localhost',
        storefrontDomain: 'sites.localhost',
        dataDir: dataDir1,
        vaultKek,
        allowDevHostHeader: true,
        botChallenge: { mode: 'none', powDifficulty: 0 },
        admin: {
          host: '127.0.0.1',
          port: 0,
          token: ADMIN_TOKEN,
          sessionTtlSeconds: 3600,
        },
        backup: {
          encryptionKey: backupKey,
          keyId: 'backup-v1',
          prefix: 'backups/',
          retentionCount: 2,
          includeLocalMedia: true,
          localDir: backupDir,
        },
      },
      mailer: new MemoryMailer(),
      pushSender: new MemoryPushSender(),
      objectStorage: new LocalDiskObjectStorageAdapter(path.join(dataDir1, 'media')),
      plugins: [createStorefrontPlugin(), admin1.plugin],
    });

    const baseUrl1 = await server1.start();
    server1.config.publicBaseUrl = baseUrl1;
    activeServers.push(server1);
    const adminUrl1 = admin1.adminAddress!;

    // 1. Seed real user data: sovereign identity, Space, media upload, storefront, WS sync, Drop-Box booking
    const http1 = new ShimHttpClient({ baseUrl: baseUrl1 });
    const identity = new SovereignIdentityShim({ httpClient: http1 });
    await identity.unlock();
    const mnemonic = await identity.exportMnemonic();

    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const store1 = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const client1 = await SpaceClient.createSpace({
      store: store1,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
      initialApps: [
        {
          appId: 'storefront',
          schemaUri: 'https://molecular.spec/apps/storefront/site.v1.schema.json',
          visibility: ['public-read'],
          allowedRoles: ['steward'],
        },
        {
          appId: 'appointments',
          schemaUri: BOOKING_REQUEST_SCHEMA_URI,
          visibility: ['private', 'public-dropbox'],
          allowedRoles: ['steward'],
        },
      ],
    });
    const appointments1 = new AppointmentsApp(client1);
    const relay1 = new WebSocketRelaySyncShim({ httpClient: http1 });
    const reg1 = await relay1.registerSpace({ spaceDid: spaceKey.did, subdomain: 'restore-cafe' });
    expect(reg1.subdomain).toMatch(/^restore-cafe-[a-z]{3}$/);

    const mediaShim1 = new HttpMediaShim({ httpClient: http1 });
    const pngBuf = await sharp({
      create: { width: 40, height: 40, channels: 3, background: { r: 90, g: 130, b: 80 } },
    })
      .png()
      .toBuffer();
    const uploaded = await mediaShim1.uploadAsset(
      spaceKey.did,
      new Uint8Array(pngBuf),
      'image/png',
    );

    const site: SiteDocument = {
      version: 1,
      spaceDid: spaceKey.did,
      dropboxPubKey: toBase64Url(dropboxKey.publicKey),
      profile: {
        name: 'Restore Cafe',
        tagline: 'Survives total VPS disk loss',
        locale: 'en-US',
        timezone: 'UTC',
        photoUrl: uploaded.publicUrl,
      },
      services: [
        {
          id: 'espresso',
          name: 'Espresso Tasting',
          durationMinutes: 45,
          price: { amount: 15, currency: 'USD' },
        },
      ],
      openingHours: [{ dayOfWeek: ['Mon', 'Tue'], opens: '08:00', closes: '16:00' }],
      busySlots: [],
      contactEnabled: true,
    };
    await appointments1.saveStorefront(site);

    const t1 = await relay1.connect([spaceKey.did]);
    await store1.sync(t1);
    await relay1.disconnect();
    await store1.close();

    const bookingEnvelope = await sealDropBoxEnvelope({
      spaceDid: spaceKey.did,
      recipientX25519PublicKey: dropboxKey.publicKey,
      payload: {
        appId: 'appointments',
        schema: BOOKING_REQUEST_SCHEMA_URI,
        senderDid: null,
        body: {
          serviceId: 'espresso',
          requestedStart: '2026-12-10T10:00:00Z',
          durationMinutes: 45,
          customerName: 'Maya',
          contact: 'maya@example.com',
        },
      },
    });
    await submitDropBoxEnvelope({
      endpointUrl: `${baseUrl1}/api/dropbox`,
      envelope: bookingEnvelope,
    });

    const cliEnv: NodeJS.ProcessEnv = {
      MOLECULAR_ADMIN_URL: adminUrl1,
      MOLECULAR_ADMIN_TOKEN: ADMIN_TOKEN,
      MOLECULAR_ADMIN_ACTOR: 'backup-drill',
      MOLECULAR_DATA_DIR: dataDir1,
      MOLECULAR_BACKUP_KEY: backupKeyB64,
      MOLECULAR_BACKUP_DIR: backupDir,
      MOLECULAR_BACKUP_RETENTION_COUNT: '2',
      MOLECULAR_BACKUP_INCLUDE_LOCAL_MEDIA: 'true',
    };

    // 2. Create 3 snapshots (2 via live API + 1 via offline run-cron) and verify retention keeps 2
    const snap1 = await execCli(['backup', 'create', '--json'], cliEnv);
    expect(snap1.code).toBe(0);
    const snap2 = await execCli(['backup', 'create', '--json'], cliEnv);
    expect(snap2.code).toBe(0);
    const snap3 = await execCli(['backup', 'run-cron', '--json'], cliEnv);
    expect(snap3.code).toBe(0);
    const snap3Json = JSON.parse(snap3.stdout) as { key: string; prunedKeys: string[]; fileCount: number };
    expect(snap3Json.prunedKeys.length).toBeGreaterThanOrEqual(1);
    expect(snap3Json.fileCount).toBeGreaterThanOrEqual(4); // 2 sqlite + payloads + local media

    const listRes = await execCli(['backup', 'list', '--json'], cliEnv);
    expect(listRes.code).toBe(0);
    const listed = (JSON.parse(listRes.stdout) as { backups: Array<{ key: string }> }).backups;
    expect(listed).toHaveLength(2);
    const latestKey = listed[0]!.key;

    // 3. Verify snapshot checksums via live Admin API
    const verifyRes = await execCli(['backup', 'verify', latestKey, '--json'], cliEnv);
    expect(verifyRes.code).toBe(0);
    const verified = JSON.parse(verifyRes.stdout) as {
      key: string;
      keyId: string;
      includesLocalMedia: boolean;
    };
    expect(verified.key).toBe(latestKey);
    expect(verified.keyId).toBe('backup-v1');
    expect(verified.includesLocalMedia).toBe(true);

    // 4. Shut down Server #1 (simulating complete loss of original VPS)
    await server1.close();
    activeServers.pop();

    // 5. Prepare restoredDir with existing dummy DB + corrupted stale WAL/SHM sidecars
    await fs.mkdir(restoredDir, { recursive: true });
    await fs.writeFile(path.join(restoredDir, 'control-plane.sqlite'), 'corrupted-old-db');
    await fs.writeFile(path.join(restoredDir, 'control-plane.sqlite-wal'), 'stale-wal-garbage');
    await fs.writeFile(path.join(restoredDir, 'willow.sqlite-wal'), 'stale-willow-wal');

    // Without --force, restore refuses to overwrite existing databases
    const refusedRestore = await execCli(
      ['backup', 'restore', latestKey, '--target', restoredDir],
      cliEnv,
    );
    expect(refusedRestore.code).toBe(1);
    expect(refusedRestore.stderr).toContain('--force');

    // With --force, restore succeeds and clears stale WAL sidecars
    const restoreRes = await execCli(
      ['backup', 'restore', latestKey, '--target', restoredDir, '--force', '--json'],
      cliEnv,
    );
    expect(restoreRes.code).toBe(0);
    const restoredMeta = JSON.parse(restoreRes.stdout) as {
      restoredFileCount: number;
      manifest: { files: Array<{ relativePath: string }> };
    };
    expect(restoredMeta.restoredFileCount).toBeGreaterThanOrEqual(4);
    expect(
      restoredMeta.manifest.files.some((f) => f.relativePath.includes('.dev-vault-kek')),
    ).toBe(false);

    // Confirm stale WAL files were cleaned up before boot
    await expect(fs.stat(path.join(restoredDir, 'control-plane.sqlite-wal'))).rejects.toThrow();
    await expect(fs.stat(path.join(restoredDir, 'willow.sqlite-wal'))).rejects.toThrow();

    // 6. Boot fresh Server #2 strictly from restoredDir
    const admin2 = createAdminPlugin();
    const server2 = await createMolecularServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        coreDomain: 'app.localhost',
        storefrontDomain: 'sites.localhost',
        dataDir: restoredDir,
        vaultKek,
        allowDevHostHeader: true,
        botChallenge: { mode: 'none', powDifficulty: 0 },
        admin: {
          host: '127.0.0.1',
          port: 0,
          token: ADMIN_TOKEN,
          sessionTtlSeconds: 3600,
        },
      },
      mailer: new MemoryMailer(),
      pushSender: new MemoryPushSender(),
      objectStorage: new LocalDiskObjectStorageAdapter(path.join(restoredDir, 'media')),
      plugins: [createStorefrontPlugin(), admin2.plugin],
    });

    const baseUrl2 = await server2.start();
    server2.config.publicBaseUrl = baseUrl2;
    activeServers.push(server2);

    // 7. Verify restored pathed Free storefront, stats, media file, and Drop-Box booking recovery
    const storefrontRes = await fetch(`${baseUrl2}/@${reg1.subdomain}`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
    });
    expect(storefrontRes.status).toBe(200);
    const html = await storefrontRes.text();
    expect(html).toContain('Restore Cafe');
    expect(html).toContain('Espresso Tasting');

    const siteJsonRes = await fetch(`${baseUrl2}/@${reg1.subdomain}/site.json`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
    });
    expect(siteJsonRes.status).toBe(200);
    const restoredSite = (await siteJsonRes.json()) as SiteDocument;
    expect(restoredSite.spaceDid).toBe(spaceKey.did);

    const stats2 = await execCli(['stats', '--json'], {
      MOLECULAR_ADMIN_URL: admin2.adminAddress!,
      MOLECULAR_ADMIN_TOKEN: ADMIN_TOKEN,
    });
    expect(stats2.code).toBe(0);
    const stats2Json = JSON.parse(stats2.stdout) as {
      totalAccounts: number;
      activeSpaces: number;
      pendingDropBoxItems: number;
      mediaAssetCount: number;
    };
    expect(stats2Json.totalAccounts).toBe(1);
    expect(stats2Json.activeSpaces).toBe(1);
    expect(stats2Json.pendingDropBoxItems).toBe(1);
    expect(stats2Json.mediaAssetCount).toBe(1);

    // Re-authenticate on Server #2 with original sovereign mnemonic and decrypt buffered booking
    const http2 = new ShimHttpClient({ baseUrl: baseUrl2 });
    const identity2 = new SovereignIdentityShim({ httpClient: http2 });
    await identity2.unlock({ mnemonic });

    const dropbox2 = new HttpDropBoxShim({ httpClient: http2, ackSigner: steward });
    const pending = await dropbox2.pullPending(spaceKey.did);
    expect(pending).toHaveLength(1);

    const freshStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const relay2 = new WebSocketRelaySyncShim({ httpClient: http2 });
    const t2 = await relay2.connect([spaceKey.did]);
    await freshStore.sync(t2);
    await relay2.disconnect();

    const recoveredClient = new SpaceClient({
      store: freshStore,
      actor: steward,
      actorX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });
    const decryptedBooking = await recoveredClient.openDropBox(pending[0]!.envelope);
    expect((decryptedBooking.body as { customerName: string }).customerName).toBe('Maya');
    await freshStore.close();
  });
});
