import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

import type {
  LocalFileStorage,
  LocalFileWriteSession,
  LocalStoredFileInfo,
} from '@molecular/app-files';

const SHA256_RE = /^[0-9a-f]{64}$/;

function assertSha256(sha256: string): string {
  const normalized = sha256.toLowerCase();
  if (!SHA256_RE.test(normalized)) {
    throw new Error('Invalid SHA-256 hash for filesystem P2P storage.');
  }
  return normalized;
}

function sanitizeSpaceDirName(spaceDid: string): string {
  const cleaned = spaceDid.replace(/[^a-zA-Z0-9._-]/g, '_');
  if (cleaned.length === 0) {
    throw new Error('Invalid spaceDid for filesystem P2P storage.');
  }
  return cleaned.slice(0, 128);
}

/**
 * Streams a file on disk through Node's native SHA-256 hasher without loading
 * the entire file into memory.
 */
export async function computeStreamSha256Hex(filePath: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fsSync.createReadStream(filePath);
    stream.on('data', (chunk) => {
      hash.update(chunk);
    });
    stream.on('error', reject);
    stream.on('end', () => {
      resolve(hash.digest('hex'));
    });
  });
}

/**
 * Node.js filesystem-backed P2P Disk blob storage implementing LocalFileStorage.
 * Stores content-addressed blobs under `<rootDir>/<spaceDir>/<sha256>` with
 * atomic temp-file commits, random-access chunk reads/writes, and streaming SHA-256.
 */
export class FsFileStorage implements LocalFileStorage {
  public readonly backend = 'fs' as const;
  public readonly rootDir: string;

  constructor(rootDir: string) {
    this.rootDir = path.resolve(rootDir);
  }

  public getSpaceDir(spaceDid: string): string {
    return path.join(this.rootDir, sanitizeSpaceDirName(spaceDid));
  }

  public getBlobPath(spaceDid: string, sha256: string): string {
    const hash = assertSha256(sha256);
    return path.join(this.getSpaceDir(spaceDid), hash);
  }

  public async hasFile(spaceDid: string, sha256: string): Promise<boolean> {
    const filePath = this.getBlobPath(spaceDid, sha256);
    try {
      const stat = await fs.stat(filePath);
      return stat.isFile();
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  public async putFile(
    spaceDid: string,
    sha256: string,
    data: Blob | Uint8Array,
  ): Promise<number> {
    const hash = assertSha256(sha256);
    const spaceDir = this.getSpaceDir(spaceDid);
    await fs.mkdir(spaceDir, { recursive: true });
    const bytes =
      data instanceof Uint8Array
        ? data
        : new Uint8Array(await data.arrayBuffer());
    const finalPath = path.join(spaceDir, hash);
    const tempPath = path.join(spaceDir, `${hash}.${crypto.randomUUID().slice(0, 8)}.part`);
    try {
      await fs.writeFile(tempPath, bytes);
      await fs.rename(tempPath, finalPath);
    } catch (err) {
      await fs.unlink(tempPath).catch(() => {});
      throw err;
    }
    return bytes.byteLength;
  }

  public async beginWrite(
    spaceDid: string,
    sha256: string,
    totalBytes: number,
  ): Promise<LocalFileWriteSession> {
    const hash = assertSha256(sha256);
    const spaceDir = this.getSpaceDir(spaceDid);
    await fs.mkdir(spaceDir, { recursive: true });

    const finalPath = path.join(spaceDir, hash);
    const tempPath = path.join(spaceDir, `${hash}.${crypto.randomUUID().slice(0, 8)}.part`);
    const handle = await fs.open(tempPath, 'w+');
    if (totalBytes > 0) {
      await handle.truncate(totalBytes);
    }
    let closed = false;

    return {
      writeChunk: async (offset: number, bytes: Uint8Array): Promise<void> => {
        if (closed) {
          throw new Error('Write session is already closed.');
        }
        if (offset < 0 || (totalBytes > 0 && offset + bytes.byteLength > totalBytes)) {
          throw new Error('Chunk write out of bounds.');
        }
        await handle.write(bytes, 0, bytes.byteLength, offset);
      },
      commit: async (): Promise<void> => {
        if (closed) {
          return;
        }
        closed = true;
        await handle.sync().catch(() => {});
        await handle.close();
        await fs.rename(tempPath, finalPath);
      },
      abort: async (): Promise<void> => {
        if (closed) {
          return;
        }
        closed = true;
        await handle.close().catch(() => {});
        await fs.unlink(tempPath).catch(() => {});
      },
    };
  }

  public async readChunk(
    spaceDid: string,
    sha256: string,
    offset: number,
    length: number,
  ): Promise<Uint8Array | null> {
    if (offset < 0 || length < 0) {
      return null;
    }
    const filePath = this.getBlobPath(spaceDid, sha256);
    let handle: fs.FileHandle | null = null;
    try {
      handle = await fs.open(filePath, 'r');
      const stat = await handle.stat();
      if (offset > stat.size) {
        return null;
      }
      const toRead = Math.min(length, stat.size - offset);
      if (toRead === 0) {
        return new Uint8Array(0);
      }
      const buf = Buffer.allocUnsafe(toRead);
      const { bytesRead } = await handle.read(buf, 0, toRead, offset);
      return new Uint8Array(buf.buffer, buf.byteOffset, bytesRead).slice();
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw err;
    } finally {
      await handle?.close().catch(() => {});
    }
  }

  public async getFileBlob(
    spaceDid: string,
    sha256: string,
    mimeType = 'application/octet-stream',
  ): Promise<Blob | null> {
    const filePath = this.getBlobPath(spaceDid, sha256);
    try {
      const buf = await fs.readFile(filePath);
      return new Blob([Uint8Array.from(buf)], { type: mimeType });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw err;
    }
  }

  public async computeSha256(spaceDid: string, sha256: string): Promise<string | null> {
    const filePath = this.getBlobPath(spaceDid, sha256);
    try {
      await fs.access(filePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw err;
    }
    return computeStreamSha256Hex(filePath);
  }

  public async deleteFile(spaceDid: string, sha256: string): Promise<void> {
    const filePath = this.getBlobPath(spaceDid, sha256);
    await fs.unlink(filePath).catch((err: NodeJS.ErrnoException) => {
      if (err.code !== 'ENOENT') {
        throw err;
      }
    });
  }

  public async listFiles(spaceDid: string): Promise<LocalStoredFileInfo[]> {
    const spaceDir = this.getSpaceDir(spaceDid);
    try {
      const entries = await fs.readdir(spaceDir);
      const items: LocalStoredFileInfo[] = [];
      for (const name of entries) {
        if (!SHA256_RE.test(name)) {
          continue;
        }
        try {
          const stat = await fs.stat(path.join(spaceDir, name));
          if (stat.isFile()) {
            items.push({ sha256: name, sizeBytes: stat.size });
          }
        } catch {
          // Ignore concurrently removed file
        }
      }
      return items;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return [];
      }
      throw err;
    }
  }

  public async getUsageBytes(spaceDid: string): Promise<number> {
    const files = await this.listFiles(spaceDid);
    return files.reduce((sum, f) => sum + f.sizeBytes, 0);
  }

  public async clearSpace(spaceDid: string): Promise<void> {
    await fs.rm(this.getSpaceDir(spaceDid), { recursive: true, force: true });
  }

  /**
   * Removes orphaned `*.tmp` files left behind by interrupted writes (e.g. SIGKILL or power loss).
   */
  public async cleanupStaleTempFiles(): Promise<number> {
    let removed = 0;
    let spaceDirs: string[];
    try {
      spaceDirs = await fs.readdir(this.rootDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return 0;
      }
      throw err;
    }

    for (const dirName of spaceDirs) {
      const fullDir = path.join(this.rootDir, dirName);
      let entries: string[];
      try {
        entries = await fs.readdir(fullDir);
      } catch {
        continue;
      }
      for (const name of entries) {
        if (name.endsWith('.tmp')) {
          await fs.unlink(path.join(fullDir, name)).catch(() => {});
          removed += 1;
        }
      }
    }
    return removed;
  }

  /**
   * Streams and verifies SHA-256 of every blob stored on disk across all Spaces.
   * Any corrupted blob is removed immediately so this node never serves poison chunks
   * to peers and can re-fetch a clean copy from healthy peers.
   */
  public async verifyAllBlobs(): Promise<{
    checked: number;
    quarantined: Array<{ spaceDir: string; sha256: string; reason: string }>;
  }> {
    let checked = 0;
    const quarantined: Array<{ spaceDir: string; sha256: string; reason: string }> = [];
    let spaceDirs: string[];
    try {
      spaceDirs = await fs.readdir(this.rootDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return { checked: 0, quarantined: [] };
      }
      throw err;
    }

    for (const spaceDirName of spaceDirs) {
      const fullSpaceDir = path.join(this.rootDir, spaceDirName);
      let entries: string[];
      try {
        entries = await fs.readdir(fullSpaceDir);
      } catch {
        continue;
      }
      for (const name of entries) {
        if (!SHA256_RE.test(name)) {
          continue;
        }
        const blobPath = path.join(fullSpaceDir, name);
        checked += 1;
        try {
          const actual = await computeStreamSha256Hex(blobPath);
          if (actual !== name) {
            await fs.unlink(blobPath).catch(() => {});
            quarantined.push({
              spaceDir: spaceDirName,
              sha256: name,
              reason: `SHA-256 mismatch (got ${actual.slice(0, 12)}…)`,
            });
          }
        } catch (err) {
          await fs.unlink(blobPath).catch(() => {});
          quarantined.push({
            spaceDir: spaceDirName,
            sha256: name,
            reason: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }

    return { checked, quarantined };
  }
}
