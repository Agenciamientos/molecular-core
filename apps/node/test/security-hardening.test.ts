import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  generateEd25519KeyPair,
  generateEpochKey,
  generateX25519KeyPair,
  isPathCoveredByCapabilities,
  issueCapabilityToken,
  randomBytes,
  toBase64Url,
} from '@molecular/protocol';
import { afterEach, describe, expect, it } from 'vitest';

import { runNodeCli } from '../src/cli.js';
import { buildDocPathMap } from '../src/docs-sync.js';
import {
  assertNotRunningAsRoot,
  assertRealPathInsideRoot,
  checkFilePermissionsStrict,
  detectExternalSyncMarkers,
} from '../src/fs-safety.js';
import {
  buildKeystoreFromPairing,
  getKeystorePath,
  KeystorePassphraseRequiredError,
  loadNodeKeystore,
  renameNodeKeystore,
  saveNodeKeystore,
} from '../src/keystore.js';

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'molecular-sec-'): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeSampleKeystoreData() {
  const deviceSign = generateEd25519KeyPair();
  const deviceX25519 = generateX25519KeyPair();
  const spaceKey = generateEd25519KeyPair();
  const stewardKey = generateEd25519KeyPair();
  const stewardX25519 = generateX25519KeyPair();
  const billingKey = generateEd25519KeyPair();
  const dropboxKey = generateX25519KeyPair();
  return buildKeystoreFromPairing({
    serverUrl: 'https://app.molpub.online',
    appBaseUrl: 'https://app.molpub.online',
    deviceLabel: 'Hardened Node',
    deviceSign,
    deviceX25519,
    bundle: {
      mode: 'sovereign-local',
      spaceDid: spaceKey.did,
      stewardDid: stewardKey.did,
      stewardX25519PubKey: toBase64Url(stewardX25519.publicKey),
      subdomain: 'home',
      billingAuthPrivateKey: toBase64Url(billingKey.privateKey),
      rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
      dropboxPrivateKey: toBase64Url(dropboxKey.privateKey),
      historicalEpochKeys: { '1': toBase64Url(generateEpochKey()) },
    },
  });
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Security Hardening (Sections 1-3)', () => {
  it('rejects symlink escapes and symbolic link targets inside sync roots', async () => {
    const root = await makeTempDir('mol-root-');
    const outside = await makeTempDir('mol-outside-');
    await fs.writeFile(path.join(outside, 'secret.txt'), 'nope', 'utf8');

    const linkDir = path.join(root, 'escaped-dir');
    await fs.symlink(outside, linkDir);

    await expect(
      assertRealPathInsideRoot(root, path.join(linkDir, 'new-file.txt')),
    ).rejects.toThrow(/symlink|outside/i);

    const directLink = path.join(root, 'direct-link.txt');
    await fs.symlink(path.join(outside, 'secret.txt'), directLink);
    await expect(assertRealPathInsideRoot(root, directLink)).rejects.toThrow(/symbolic link/i);

    await expect(
      assertRealPathInsideRoot(root, path.join(root, 'normal-subdir', 'ok.txt')),
    ).resolves.toBeUndefined();
  });

  it('detects external sync markers and permissive file modes', async () => {
    const dir = await makeTempDir('mol-markers-');
    await fs.mkdir(path.join(dir, '.stfolder'));
    await fs.writeFile(path.join(dir, '.dropbox'), '', 'utf8');

    const markers = await detectExternalSyncMarkers(dir);
    expect(markers).toContain('.stfolder');
    expect(markers).toContain('.dropbox');

    const secretFile = path.join(dir, 'keystore.json');
    await fs.writeFile(secretFile, '{}', { mode: 0o644 });
    await fs.chmod(secretFile, 0o644);
    const loose = await checkFilePermissionsStrict(secretFile);
    expect(loose.ok).toBe(false);
    expect(loose.modeOctal).toBe('644');

    await fs.chmod(secretFile, 0o600);
    const strict = await checkFilePermissionsStrict(secretFile);
    expect(strict.ok).toBe(true);
  });

  it('refuses root UID 0 unless explicitly overridden', () => {
    expect(() => assertNotRunningAsRoot({ getUid: () => 0 })).toThrow(/root/i);
    expect(() =>
      assertNotRunningAsRoot({ getUid: () => 0, allowRoot: true }),
    ).not.toThrow();
    expect(() =>
      assertNotRunningAsRoot({
        getUid: () => 0,
        env: { MOLECULAR_NODE_ALLOW_ROOT: '1' },
      }),
    ).not.toThrow();
    expect(() => assertNotRunningAsRoot({ getUid: () => 1000 })).not.toThrow();
  });

  it('requires --yes when switching a folder to two-way mode via CLI', async () => {
    const dataDir = await makeTempDir('mol-cli-twoway-');
    const errs: string[] = [];
    const outs: string[] = [];

    const codeBlocked = await runNodeCli(
      ['--data-dir', dataDir, 'config', 'set-mode', '--category', 'files', '--mode', 'two-way'],
      { stdout: (l) => outs.push(l), stderr: (l) => errs.push(l) },
    );
    expect(codeBlocked).toBe(1);
    expect(errs.join('\n')).toMatch(/--yes/i);

    const codeConfirmed = await runNodeCli(
      [
        '--data-dir',
        dataDir,
        'config',
        'set-mode',
        '--category',
        'files',
        '--mode',
        'two-way',
        '--yes',
      ],
      { stdout: (l) => outs.push(l), stderr: (l) => errs.push(l) },
    );
    expect(codeConfirmed).toBe(0);
  });

  it('disambiguates colliding sanitized Doc titles deterministically', () => {
    const map = buildDocPathMap([
      { id: 'doc-111111', title: 'Notes: Plan' },
      { id: 'doc-222222', title: 'Notes/ Plan' },
    ]);
    expect(map.get('doc-111111')).toBe('Notes_ Plan.md');
    expect(map.get('doc-222222')).toBe('Notes_ Plan (doc-2222).md');
  });

  it('encrypts and decrypts keystore.json at rest with scrypt + AES-256-GCM', async () => {
    const dataDir = await makeTempDir('mol-enc-ks-');
    const ksData = makeSampleKeystoreData();
    const passphrase = 'correct-horse-battery-staple';

    await saveNodeKeystore(dataDir, ksData, { passphrase });
    const rawOnDisk = JSON.parse(await fs.readFile(getKeystorePath(dataDir), 'utf8')) as Record<
      string,
      unknown
    >;
    expect(rawOnDisk.encrypted).toBe(true);
    expect(rawOnDisk.kdf).toBe('scrypt');
    expect(rawOnDisk.deviceSign).toBeUndefined();

    await expect(loadNodeKeystore(dataDir)).rejects.toBeInstanceOf(
      KeystorePassphraseRequiredError,
    );
    await expect(loadNodeKeystore(dataDir, { passphrase: 'wrong-password' })).rejects.toThrow(
      /decrypt/i,
    );

    const loaded = await loadNodeKeystore(dataDir, { passphrase });
    expect(loaded?.deviceSign.did).toBe(ksData.deviceSign.did);

    const renamed = await renameNodeKeystore(dataDir, 'Renamed Encrypted Node', { passphrase });
    expect(renamed.deviceLabel).toBe('Renamed Encrypted Node');

    // Verify CLI keystore encrypt / decrypt roundtrip
    const passFile = path.join(dataDir, 'pass.txt');
    await fs.writeFile(passFile, `${passphrase}\n`, { mode: 0o600 });

    const decCode = await runNodeCli(
      ['--data-dir', dataDir, '--passphrase-file', passFile, 'keystore', 'decrypt'],
      { stdout: () => {}, stderr: () => {} },
    );
    expect(decCode).toBe(0);
    const plain = JSON.parse(await fs.readFile(getKeystorePath(dataDir), 'utf8')) as Record<
      string,
      unknown
    >;
    expect(plain.encrypted).toBeUndefined();
    expect(plain.deviceLabel).toBe('Renamed Encrypted Node');

    const encCode = await runNodeCli(
      ['--data-dir', dataDir, '--passphrase-file', passFile, 'keystore', 'encrypt'],
      { stdout: () => {}, stderr: () => {} },
    );
    expect(encCode).toBe(0);
    const reEncrypted = JSON.parse(await fs.readFile(getKeystorePath(dataDir), 'utf8')) as Record<
      string,
      unknown
    >;
    expect(reEncrypted.encrypted).toBe(true);
  });

  it('scopes companion-node pairing keystore to read-only storefront/inbox and write files/docs/node-status', () => {
    const deviceSign = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const spaceKey = generateEd25519KeyPair();
    const stewardKey = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();

    const capability = issueCapabilityToken({
      spaceDid: spaceKey.did,
      issuer: stewardKey,
      audienceDid: deviceSign.did,
      caps: [
        { with: 'app:*', can: 'app/read' },
        { with: 'app:files', can: 'app/write' },
        { with: 'app:docs', can: 'app/write' },
        { with: 'app:node-status', can: 'app/write' },
      ],
    });

    // Can read everything
    expect(isPathCoveredByCapabilities('/apps/storefront/site.json', capability.caps, 'app/read')).toBe(true);
    expect(isPathCoveredByCapabilities('/apps/inbox/mail-1', capability.caps, 'app/read')).toBe(true);
    expect(isPathCoveredByCapabilities('/apps/files/a.pdf', capability.caps, 'app/read')).toBe(true);

    // Can write only files, docs, and node-status
    expect(isPathCoveredByCapabilities('/apps/files/a.pdf', capability.caps, 'app/write')).toBe(true);
    expect(isPathCoveredByCapabilities('/apps/docs/readme', capability.caps, 'app/write')).toBe(true);
    expect(isPathCoveredByCapabilities('/apps/node-status/dev1', capability.caps, 'app/write')).toBe(true);

    // Cannot deface storefront or mutate inbox/feed/appointments/control log
    expect(isPathCoveredByCapabilities('/apps/storefront/site.json', capability.caps, 'app/write')).toBe(false);
    expect(isPathCoveredByCapabilities('/apps/inbox/mail-1', capability.caps, 'app/write')).toBe(false);
    expect(isPathCoveredByCapabilities('/apps/feed/post-1', capability.caps, 'app/write')).toBe(false);
    expect(isPathCoveredByCapabilities('/apps/appointments/book-1', capability.caps, 'app/write')).toBe(false);
    expect(isPathCoveredByCapabilities('/_meta/control/0001', capability.caps, 'app/write')).toBe(false);

    // Builds keystore cleanly without billingAuthPrivateKey or dropboxPrivateKey
    const ks = buildKeystoreFromPairing({
      serverUrl: 'https://app.molpub.online',
      appBaseUrl: 'https://app.molpub.online',
      deviceLabel: 'Scoped Node',
      deviceSign,
      deviceX25519,
      bundle: {
        mode: 'sovereign-local',
        spaceDid: spaceKey.did,
        stewardDid: stewardKey.did,
        stewardX25519PubKey: toBase64Url(stewardX25519.publicKey),
        subdomain: 'home',
        rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
        capability,
        historicalEpochKeys: { '1': toBase64Url(generateEpochKey()) },
      },
    });
    expect(ks.billingAuthKey).toBeUndefined();
    expect(ks.dropboxPrivateKey).toBeUndefined();
    expect(ks.capability?.aud).toBe(deviceSign.did);
  });
});
