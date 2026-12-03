import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { computeSha256Hex } from '@molecular/app-files';
import { afterEach, describe, expect, it } from 'vitest';

import { FsFileStorage } from '../src/fs-file-storage.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-fs-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('FsFileStorage', () => {
  const spaceDid = 'did:key:z6MkTestSpaceFsStorage000001';

  it('stores, reads chunks, stream-hashes, lists, and deletes blobs', async () => {
    const dir = await makeTempDir();
    const storage = new FsFileStorage(dir);
    expect(storage.backend).toBe('fs');

    const payload = new Uint8Array(25_000).map((_, i) => (i * 13 + 5) & 0xff);
    const sha256 = await computeSha256Hex(payload);

    expect(await storage.hasFile(spaceDid, sha256)).toBe(false);
    const written = await storage.putFile(spaceDid, sha256, payload);
    expect(written).toBe(payload.byteLength);
    expect(await storage.hasFile(spaceDid, sha256)).toBe(true);

    // Random-access chunk read
    const midChunk = await storage.readChunk(spaceDid, sha256, 4096, 2048);
    expect(midChunk).toEqual(payload.subarray(4096, 4096 + 2048));

    // Streaming SHA-256 matches WebCrypto SHA-256
    const streamedHash = await storage.computeSha256(spaceDid, sha256);
    expect(streamedHash).toBe(sha256);

    // Listing & usage
    const files = await storage.listFiles(spaceDid);
    expect(files).toEqual([{ sha256, sizeBytes: payload.byteLength }]);
    expect(await storage.getUsageBytes(spaceDid)).toBe(payload.byteLength);

    // Delete & clear
    await storage.deleteFile(spaceDid, sha256);
    expect(await storage.hasFile(spaceDid, sha256)).toBe(false);
    expect(await storage.getUsageBytes(spaceDid)).toBe(0);
  });

  it('supports out-of-order chunked beginWrite/commit and cleans up temp file on abort', async () => {
    const dir = await makeTempDir();
    const storage = new FsFileStorage(dir);

    const data = new Uint8Array(16_384).map((_, i) => (i * 31) & 0xff);
    const sha256 = await computeSha256Hex(data);

    const session = await storage.beginWrite(spaceDid, sha256, data.byteLength);
    // Write second half before first half
    await session.writeChunk(8192, data.subarray(8192));
    await session.writeChunk(0, data.subarray(0, 8192));
    await session.commit();

    expect(await storage.computeSha256(spaceDid, sha256)).toBe(sha256);

    // Aborted write leaves no final blob or leftover .part files
    const abortedHash = 'a'.repeat(64);
    const aborted = await storage.beginWrite(spaceDid, abortedHash, 1024);
    await aborted.writeChunk(0, new Uint8Array(512).fill(7));
    await aborted.abort();

    expect(await storage.hasFile(spaceDid, abortedHash)).toBe(false);
    const entries = await fs.readdir(storage.getSpaceDir(spaceDid));
    expect(entries.filter((name) => name.endsWith('.part'))).toEqual([]);
  });

  it('rejects invalid SHA-256 hashes to prevent path traversal', async () => {
    const dir = await makeTempDir();
    const storage = new FsFileStorage(dir);

    await expect(storage.hasFile(spaceDid, '../etc/passwd')).rejects.toThrow(/Invalid SHA-256/i);
    await expect(storage.putFile(spaceDid, 'not-a-hash', new Uint8Array(1))).rejects.toThrow(
      /Invalid SHA-256/i,
    );
  });
});
