import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { DEFAULT_DOCS_APP_ID, DOC_RECORD_SCHEMA_URI, DocsApp } from '@molecular/app-docs';
import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import { generateEd25519KeyPair, generateX25519KeyPair } from '@molecular/protocol';
import { afterEach, describe, expect, it } from 'vitest';

import { DocsSyncEngine, isAllowedDocExtension } from '../src/docs-sync.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-docs-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('DocsSyncEngine (Text/Markdown Only, LWW + Echo Prevention)', () => {
  it('filters strictly to .md, .markdown, and .txt extensions', () => {
    expect(isAllowedDocExtension('README.md')).toBe(true);
    expect(isAllowedDocExtension('notes.markdown')).toBe(true);
    expect(isAllowedDocExtension('todo.txt')).toBe(true);
    expect(isAllowedDocExtension('photo.png')).toBe(false);
    expect(isAllowedDocExtension('archive.zip')).toBe(false);
  });

  it('syncs remote docs to disk, ignores non-text files, prevents echo loops, and publishes local edits', async () => {
    const dir = await makeTempDir();
    const docsDir = path.join(dir, 'docs');

    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const client = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropbox,
      initialApps: [
        {
          appId: DEFAULT_DOCS_APP_ID,
          schemaUri: DOC_RECORD_SCHEMA_URI,
          visibility: ['private'],
          allowedRoles: ['steward', 'member'],
        },
      ],
    });
    const docsApp = new DocsApp({ space: client });
    const remoteDoc = await docsApp.createDoc({
      title: 'Welcome',
      folder: 'Guides',
      body: '# Welcome\n\nInitial wiki body.',
    });

    const engine = new DocsSyncEngine({
      folderPath: docsDir,
      syncMode: 'two-way',
      quotaBytes: 1024 * 1024,
      deviceLabel: 'Linux Node',
      docsApp,
    });

    // 1. Remote -> Local writes Guides/Welcome.md
    const pull1 = await engine.syncRemoteToLocal();
    expect(pull1.written).toEqual(['Guides/Welcome.md']);
    const welcomePath = path.join(docsDir, 'Guides', 'Welcome.md');
    expect(await fs.readFile(welcomePath, 'utf8')).toBe('# Welcome\n\nInitial wiki body.');

    // 2. Echo prevention: scanning immediately after pull publishes ZERO updates
    const echoScan = await engine.scanLocalFolder();
    expect(echoScan.created).toEqual([]);
    expect(echoScan.updated).toEqual([]);

    // 3. Drop a binary file (ignored) and a new Markdown file (published) + edit Welcome.md
    await fs.writeFile(path.join(docsDir, 'binary.png'), new Uint8Array([1, 2, 3, 4]));
    await fs.writeFile(path.join(docsDir, 'Journal.md'), '# Day 1\n\nLocal note.', 'utf8');
    await fs.writeFile(welcomePath, '# Welcome\n\nEdited locally in Vim.', 'utf8');

    const localScan = await engine.scanLocalFolder();
    expect(localScan.created).toEqual(['Journal.md']);
    expect(localScan.updated).toEqual(['Guides/Welcome.md']);

    const updatedRemote = await docsApp.getDoc(remoteDoc.id);
    expect(updatedRemote?.body).toBe('# Welcome\n\nEdited locally in Vim.');

    const allDocs = await docsApp.listDocs();
    expect(allDocs.map((d) => d.title).sort()).toEqual(['Journal', 'Welcome']);

    // 4. Local deletion in two-way mode deletes the remote doc
    await fs.unlink(path.join(docsDir, 'Journal.md'));
    const deleteScan = await engine.scanLocalFolder();
    expect(deleteScan.deleted).toEqual(['Journal.md']);
    expect((await docsApp.listDocs()).map((d) => d.title)).toEqual(['Welcome']);

    // 5. Remote deletion removes the local file in two-way mode
    await docsApp.deleteDoc(remoteDoc.id);
    const pullAfterDelete = await engine.syncRemoteToLocal();
    expect(pullAfterDelete.removed).toEqual(['Guides/Welcome.md']);
    await expect(fs.access(welcomePath)).rejects.toThrow();

    // 6. Outbound quota enforcement skips files that exceed quotaBytes
    const smallQuotaEngine = new DocsSyncEngine({
      folderPath: docsDir,
      syncMode: 'two-way',
      quotaBytes: 32,
      deviceLabel: 'Linux Node',
      docsApp,
    });
    await fs.writeFile(path.join(docsDir, 'TooBig.md'), 'x'.repeat(128), 'utf8');
    const quotaScan = await smallQuotaEngine.scanLocalFolder();
    expect(quotaScan.skippedQuota).toEqual(['TooBig.md']);
    expect(quotaScan.created).toEqual([]);

    await store.close();
  });
});
