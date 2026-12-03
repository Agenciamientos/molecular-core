export interface LocalStoredFileInfo {
  sha256: string;
  sizeBytes: number;
}

export interface LocalFileWriteSession {
  writeChunk(offset: number, bytes: Uint8Array): Promise<void>;
  commit(): Promise<void>;
  abort(): Promise<void>;
}

/**
 * Local P2P Disk blob storage abstraction (browser OPFS, Node filesystem, or memory).
 * Files are keyed by (spaceDid, sha256) so identical files in a Space are deduplicated
 * and strictly isolated from server NVMe/S3 quotas.
 */
export interface LocalFileStorage {
  readonly backend: 'opfs' | 'memory' | 'fs';
  hasFile(spaceDid: string, sha256: string): Promise<boolean>;
  putFile(spaceDid: string, sha256: string, data: Blob | Uint8Array): Promise<number>;
  beginWrite(spaceDid: string, sha256: string, totalBytes: number): Promise<LocalFileWriteSession>;
  readChunk(
    spaceDid: string,
    sha256: string,
    offset: number,
    length: number,
  ): Promise<Uint8Array | null>;
  getFileBlob(spaceDid: string, sha256: string, mimeType?: string): Promise<Blob | null>;
  /**
   * Optional streaming SHA-256 computation over a stored blob.
   * Implemented by filesystem-backed storage to verify multi-GB files without buffering in RAM.
   */
  computeSha256?(spaceDid: string, sha256: string): Promise<string | null>;
  deleteFile(spaceDid: string, sha256: string): Promise<void>;
  listFiles(spaceDid: string): Promise<LocalStoredFileInfo[]>;
  getUsageBytes(spaceDid: string): Promise<number>;
  clearSpace(spaceDid: string): Promise<void>;
}

const SHA256_RE = /^[0-9a-f]{64}$/;

function assertSha256(sha256: string): string {
  const normalized = sha256.toLowerCase();
  if (!SHA256_RE.test(normalized)) {
    throw new Error('Invalid SHA-256 hash for local file storage.');
  }
  return normalized;
}

function sanitizeSpaceDirName(spaceDid: string): string {
  const cleaned = spaceDid.replace(/[^a-zA-Z0-9._-]/g, '_');
  if (cleaned.length === 0) {
    throw new Error('Invalid spaceDid for local file storage.');
  }
  return cleaned.slice(0, 128);
}

/**
 * In-memory P2P Disk implementation for tests and non-OPFS fallback environments.
 */
export class MemoryFileStorage implements LocalFileStorage {
  public readonly backend = 'memory' as const;
  private readonly spaces = new Map<string, Map<string, Uint8Array>>();

  private getSpaceMap(spaceDid: string, create: boolean): Map<string, Uint8Array> | null {
    let map = this.spaces.get(spaceDid);
    if (!map && create) {
      map = new Map();
      this.spaces.set(spaceDid, map);
    }
    return map ?? null;
  }

  public async hasFile(spaceDid: string, sha256: string): Promise<boolean> {
    const hash = assertSha256(sha256);
    return this.getSpaceMap(spaceDid, false)?.has(hash) ?? false;
  }

  public async putFile(spaceDid: string, sha256: string, data: Blob | Uint8Array): Promise<number> {
    const hash = assertSha256(sha256);
    const bytes =
      data instanceof Uint8Array
        ? data.slice()
        : new Uint8Array(await data.arrayBuffer());
    this.getSpaceMap(spaceDid, true)!.set(hash, bytes);
    return bytes.byteLength;
  }

  public async beginWrite(
    spaceDid: string,
    sha256: string,
    totalBytes: number,
  ): Promise<LocalFileWriteSession> {
    const hash = assertSha256(sha256);
    const buffer = new Uint8Array(Math.max(0, totalBytes));
    let closed = false;

    return {
      writeChunk: async (offset: number, bytes: Uint8Array): Promise<void> => {
        if (closed) {
          throw new Error('Write session is already closed.');
        }
        if (offset < 0 || offset + bytes.byteLength > buffer.byteLength) {
          throw new Error('Chunk write out of bounds.');
        }
        buffer.set(bytes, offset);
      },
      commit: async (): Promise<void> => {
        if (closed) {
          return;
        }
        closed = true;
        this.getSpaceMap(spaceDid, true)!.set(hash, buffer);
      },
      abort: async (): Promise<void> => {
        closed = true;
      },
    };
  }

  public async readChunk(
    spaceDid: string,
    sha256: string,
    offset: number,
    length: number,
  ): Promise<Uint8Array | null> {
    const hash = assertSha256(sha256);
    const bytes = this.getSpaceMap(spaceDid, false)?.get(hash);
    if (!bytes) {
      return null;
    }
    if (offset < 0 || offset > bytes.byteLength) {
      return null;
    }
    const end = Math.min(bytes.byteLength, offset + Math.max(0, length));
    return bytes.subarray(offset, end).slice();
  }

  public async getFileBlob(
    spaceDid: string,
    sha256: string,
    mimeType = 'application/octet-stream',
  ): Promise<Blob | null> {
    const hash = assertSha256(sha256);
    const bytes = this.getSpaceMap(spaceDid, false)?.get(hash);
    if (!bytes) {
      return null;
    }
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return new Blob([copy.buffer], { type: mimeType });
  }

  public async deleteFile(spaceDid: string, sha256: string): Promise<void> {
    const hash = assertSha256(sha256);
    this.getSpaceMap(spaceDid, false)?.delete(hash);
  }

  public async listFiles(spaceDid: string): Promise<LocalStoredFileInfo[]> {
    const map = this.getSpaceMap(spaceDid, false);
    if (!map) {
      return [];
    }
    const result: LocalStoredFileInfo[] = [];
    for (const [sha256, bytes] of map.entries()) {
      result.push({ sha256, sizeBytes: bytes.byteLength });
    }
    return result;
  }

  public async getUsageBytes(spaceDid: string): Promise<number> {
    const map = this.getSpaceMap(spaceDid, false);
    if (!map) {
      return 0;
    }
    let total = 0;
    for (const bytes of map.values()) {
      total += bytes.byteLength;
    }
    return total;
  }

  public async clearSpace(spaceDid: string): Promise<void> {
    this.spaces.delete(spaceDid);
  }
}

// Minimal structural types for browser OPFS (avoids requiring DOM lib in Node builds)
interface OpfsWritableLike {
  write(data: Blob | Uint8Array | { type: 'write'; position: number; data: Uint8Array }): Promise<void>;
  close(): Promise<void>;
  abort?(): Promise<void>;
}

interface OpfsFileHandleLike {
  readonly kind: 'file';
  readonly name: string;
  getFile(): Promise<Blob & { size: number }>;
  createWritable(options?: { keepExistingData?: boolean }): Promise<OpfsWritableLike>;
  move?(newName: string): Promise<void>;
}

interface OpfsDirectoryHandleLike {
  readonly kind: 'directory';
  readonly name: string;
  getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<OpfsDirectoryHandleLike>;
  getFileHandle(name: string, options?: { create?: boolean }): Promise<OpfsFileHandleLike>;
  removeEntry(name: string, options?: { recursive?: boolean }): Promise<void>;
  entries(): AsyncIterableIterator<[string, OpfsFileHandleLike | OpfsDirectoryHandleLike]>;
}

interface StorageManagerWithOpfs {
  getDirectory?: () => Promise<OpfsDirectoryHandleLike>;
}

export function isOpfsSupported(): boolean {
  const nav = (globalThis as unknown as { navigator?: { storage?: StorageManagerWithOpfs } })
    .navigator;
  return typeof nav?.storage?.getDirectory === 'function';
}

const OPFS_ROOT_DIR = 'molecular-p2p-disk';

/**
 * Browser OPFS-backed "Browser P2P Disk" storage.
 * Streams file chunks directly to/from sandboxed browser storage without holding
 * entire large files in JS heap memory.
 */
export class OpfsFileStorage implements LocalFileStorage {
  public readonly backend = 'opfs' as const;
  private readonly getRootDirectory: () => Promise<OpfsDirectoryHandleLike>;

  constructor(getRootDirectory?: () => Promise<OpfsDirectoryHandleLike>) {
    if (getRootDirectory) {
      this.getRootDirectory = getRootDirectory;
    } else {
      const nav = (globalThis as unknown as { navigator?: { storage?: StorageManagerWithOpfs } })
        .navigator;
      if (typeof nav?.storage?.getDirectory !== 'function') {
        throw new Error('OPFS (navigator.storage.getDirectory) is not supported in this browser.');
      }
      const storage = nav.storage;
      this.getRootDirectory = () => storage.getDirectory!();
    }
  }

  private async getSpaceDir(
    spaceDid: string,
    create: boolean,
  ): Promise<OpfsDirectoryHandleLike | null> {
    try {
      const root = await this.getRootDirectory();
      const base = await root.getDirectoryHandle(OPFS_ROOT_DIR, { create });
      return await base.getDirectoryHandle(sanitizeSpaceDirName(spaceDid), { create });
    } catch {
      return null;
    }
  }

  public async hasFile(spaceDid: string, sha256: string): Promise<boolean> {
    const hash = assertSha256(sha256);
    const dir = await this.getSpaceDir(spaceDid, false);
    if (!dir) {
      return false;
    }
    try {
      await dir.getFileHandle(hash, { create: false });
      return true;
    } catch {
      return false;
    }
  }

  public async putFile(spaceDid: string, sha256: string, data: Blob | Uint8Array): Promise<number> {
    const hash = assertSha256(sha256);
    const dir = await this.getSpaceDir(spaceDid, true);
    if (!dir) {
      throw new Error('Failed to open OPFS directory for Browser P2P Disk.');
    }
    const handle = await dir.getFileHandle(hash, { create: true });
    const writable = await handle.createWritable({ keepExistingData: false });
    try {
      await writable.write(data);
      await writable.close();
    } catch (err) {
      await writable.abort?.().catch(() => {});
      throw err;
    }
    const stored = await handle.getFile();
    return stored.size;
  }

  public async beginWrite(
    spaceDid: string,
    sha256: string,
    _totalBytes: number,
  ): Promise<LocalFileWriteSession> {
    const hash = assertSha256(sha256);
    const dir = await this.getSpaceDir(spaceDid, true);
    if (!dir) {
      throw new Error('Failed to open OPFS directory for Browser P2P Disk.');
    }
    const tempName = `${hash}.${globalThis.crypto.randomUUID().slice(0, 8)}.part`;
    const tempHandle = await dir.getFileHandle(tempName, { create: true });
    const writable = await tempHandle.createWritable({ keepExistingData: false });
    let closed = false;

    return {
      writeChunk: async (offset: number, bytes: Uint8Array): Promise<void> => {
        if (closed) {
          throw new Error('Write session is already closed.');
        }
        await writable.write({ type: 'write', position: offset, data: bytes });
      },
      commit: async (): Promise<void> => {
        if (closed) {
          return;
        }
        closed = true;
        await writable.close();
        if (typeof tempHandle.move === 'function') {
          try {
            await tempHandle.move(hash);
            return;
          } catch {
            // Fall through to stream copy if move() is unsupported
          }
        }
        const tempBlob = await tempHandle.getFile();
        const finalHandle = await dir.getFileHandle(hash, { create: true });
        const finalWritable = await finalHandle.createWritable({ keepExistingData: false });
        try {
          await finalWritable.write(tempBlob);
          await finalWritable.close();
        } finally {
          await dir.removeEntry(tempName).catch(() => {});
        }
      },
      abort: async (): Promise<void> => {
        if (closed) {
          return;
        }
        closed = true;
        await writable.abort?.().catch(() => {});
        await dir.removeEntry(tempName).catch(() => {});
      },
    };
  }

  public async readChunk(
    spaceDid: string,
    sha256: string,
    offset: number,
    length: number,
  ): Promise<Uint8Array | null> {
    const hash = assertSha256(sha256);
    const dir = await this.getSpaceDir(spaceDid, false);
    if (!dir) {
      return null;
    }
    try {
      const handle = await dir.getFileHandle(hash, { create: false });
      const file = await handle.getFile();
      if (offset < 0 || offset > file.size) {
        return null;
      }
      const end = Math.min(file.size, offset + Math.max(0, length));
      const slice = file.slice(offset, end);
      return new Uint8Array(await slice.arrayBuffer());
    } catch {
      return null;
    }
  }

  public async getFileBlob(
    spaceDid: string,
    sha256: string,
    mimeType = 'application/octet-stream',
  ): Promise<Blob | null> {
    const hash = assertSha256(sha256);
    const dir = await this.getSpaceDir(spaceDid, false);
    if (!dir) {
      return null;
    }
    try {
      const handle = await dir.getFileHandle(hash, { create: false });
      const file = await handle.getFile();
      return file.slice(0, file.size, mimeType);
    } catch {
      return null;
    }
  }

  public async deleteFile(spaceDid: string, sha256: string): Promise<void> {
    const hash = assertSha256(sha256);
    const dir = await this.getSpaceDir(spaceDid, false);
    if (!dir) {
      return;
    }
    await dir.removeEntry(hash).catch(() => {});
  }

  public async listFiles(spaceDid: string): Promise<LocalStoredFileInfo[]> {
    const dir = await this.getSpaceDir(spaceDid, false);
    if (!dir) {
      return [];
    }
    const items: LocalStoredFileInfo[] = [];
    for await (const [name, entry] of dir.entries()) {
      if (entry.kind === 'file' && SHA256_RE.test(name)) {
        try {
          const file = await entry.getFile();
          items.push({ sha256: name, sizeBytes: file.size });
        } catch {
          // Ignore unreadable entry
        }
      }
    }
    return items;
  }

  public async getUsageBytes(spaceDid: string): Promise<number> {
    const files = await this.listFiles(spaceDid);
    return files.reduce((sum, f) => sum + f.sizeBytes, 0);
  }

  public async clearSpace(spaceDid: string): Promise<void> {
    try {
      const root = await this.getRootDirectory();
      const base = await root.getDirectoryHandle(OPFS_ROOT_DIR, { create: false });
      await base.removeEntry(sanitizeSpaceDirName(spaceDid), { recursive: true });
    } catch {
      // Ignore missing directory
    }
  }
}

export function createDefaultLocalFileStorage(): LocalFileStorage {
  return isOpfsSupported() ? new OpfsFileStorage() : new MemoryFileStorage();
}
