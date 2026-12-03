import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  computeSha256Hex,
  DEFAULT_FILE_CHUNK_BYTES,
  DEFAULT_FILES_APP_ID,
  FILE_RECORD_SCHEMA_URI,
  FilesApp,
  normalizeFolderPath,
  sanitizeFileName,
} from '../src/index.js';

async function createTestSpaceClient() {
  const spaceKey = generateEd25519KeyPair();
  const stewardSign = generateEd25519KeyPair();
  const stewardX25519 = generateX25519KeyPair();
  const dropbox = generateX25519KeyPair();
  const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: stewardSign });
  const client = await SpaceClient.createSpace({
    store,
    spaceKeyPair: spaceKey,
    initialSteward: stewardSign,
    initialStewardX25519: stewardX25519,
    dropboxKeyPair: dropbox,
    initialApps: [
      {
        appId: DEFAULT_FILES_APP_ID,
        schemaUri: FILE_RECORD_SCHEMA_URI,
        visibility: ['private'],
        allowedRoles: ['steward', 'member'],
      },
    ],
  });
  return { client, store, spaceDid: spaceKey.did };
}

describe('FilesApp (Willow metadata index)', () => {
  it('publishes, lists, filters by folder, and deletes file metadata records', async () => {
    const { client, store } = await createTestSpaceClient();
    const filesApp = new FilesApp({ space: client });

    const payloadA = new Uint8Array([1, 2, 3, 4, 5]);
    const shaA = await computeSha256Hex(payloadA);
    const payloadB = new Uint8Array([9, 8, 7, 6]);
    const shaB = await computeSha256Hex(payloadB);

    const recA = await filesApp.publishFile({
      name: 'Week 1 Slides.pdf',
      folder: '/Lectures//Week 1/',
      mimeType: 'application/pdf',
      sizeBytes: payloadA.byteLength,
      sha256: shaA,
      description: 'Introductory deck',
    });

    expect(recA.name).toBe('Week 1 Slides.pdf');
    expect(recA.folder).toBe('Lectures/Week 1');
    expect(recA.chunkSize).toBe(DEFAULT_FILE_CHUNK_BYTES);
    expect(recA.chunkCount).toBe(1);
    expect(recA.sha256).toBe(shaA);

    const recB = await filesApp.publishFile({
      name: 'syllabus.md',
      sizeBytes: payloadB.byteLength,
      sha256: shaB,
    });
    expect(recB.folder).toBeUndefined();
    expect(recB.mimeType).toBe('application/octet-stream');

    const all = await filesApp.listFiles();
    expect(all).toHaveLength(2);

    const filtered = await filesApp.listFiles({ folder: 'Lectures/Week 1' });
    expect(filtered).toHaveLength(1);
    expect(filtered[0]!.id).toBe(recA.id);

    const fetched = await filesApp.getFile(recA.id);
    expect(fetched?.sha256).toBe(shaA);

    await filesApp.deleteFile(recA.id);
    expect(await filesApp.getFile(recA.id)).toBeNull();
    expect(await filesApp.listFiles()).toHaveLength(1);

    await store.close();
  });

  it('prevents accidental duplicate (folder, name, sha256) records and collapses existing duplicates', async () => {
    const { client, store } = await createTestSpaceClient();
    const filesApp = new FilesApp({ space: client });

    const sha = await computeSha256Hex(new Uint8Array([10, 20, 30]));
    const first = await filesApp.publishFile({
      name: 'photo.jpg',
      folder: 'Album',
      sizeBytes: 3,
      sha256: sha,
    });
    const second = await filesApp.publishFile({
      name: 'photo.jpg',
      folder: 'Album',
      sizeBytes: 3,
      sha256: sha,
    });
    expect(second.id).toBe(first.id);
    expect(await filesApp.listFiles()).toHaveLength(1);

    // Simulate legacy/concurrent duplicates created with allowDuplicate: true
    const dup1 = await filesApp.publishFile(
      { name: 'photo.jpg', folder: 'Album', sizeBytes: 3, sha256: sha },
      { allowDuplicate: true },
    );
    const dup2 = await filesApp.publishFile(
      { name: 'photo.jpg', folder: 'Album', sizeBytes: 3, sha256: sha },
      { allowDuplicate: true },
    );
    expect(await filesApp.listFiles()).toHaveLength(3);

    const deduped = await filesApp.deduplicateFiles();
    expect(deduped.keptCount).toBe(1);
    expect(deduped.removedIds.sort()).toEqual([dup1.id, dup2.id].sort());
    expect(await filesApp.listFiles()).toHaveLength(1);

    await store.close();
  });

  it('normalizes folder paths and rejects traversal segments', () => {
    expect(normalizeFolderPath(' /Docs//2026/ ')).toBe('Docs/2026');
    expect(normalizeFolderPath('   ')).toBeUndefined();
    expect(() => normalizeFolderPath('../secret')).toThrow();
    expect(() => normalizeFolderPath('a/./b')).toThrow();
    expect(sanitizeFileName('foo/bar\\baz.txt')).toBe('foo_bar_baz.txt');
  });
});
