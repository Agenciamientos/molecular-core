import fs from 'node:fs/promises';
import path from 'node:path';

import {
  DeleteObjectCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';

import type { S3Config } from '../config.js';

export interface StoredBackupObject {
  key: string;
  sizeBytes: number;
  lastModified: string;
}

export interface BackupStorageAdapter {
  putBackup(key: string, bytes: Uint8Array): Promise<void>;
  getBackup(key: string): Promise<Uint8Array | null>;
  listBackups(prefix: string): Promise<StoredBackupObject[]>;
  deleteBackup(key: string): Promise<void>;
}

/**
 * S3 / Backblaze B2 / Cloudflare R2 encrypted cold-snapshot storage adapter.
 */
export class S3BackupStorageAdapter implements BackupStorageAdapter {
  private readonly client: S3Client;
  private readonly bucket: string;

  constructor(config: S3Config) {
    this.bucket = config.bucket;
    this.client = new S3Client({
      region: config.region,
      ...(config.endpoint ? { endpoint: config.endpoint } : {}),
      forcePathStyle: config.forcePathStyle ?? Boolean(config.endpoint),
      credentials: {
        accessKeyId: config.accessKeyId,
        secretAccessKey: config.secretAccessKey,
      },
    });
  }

  public async putBackup(key: string, bytes: Uint8Array): Promise<void> {
    await this.client.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: key,
        Body: bytes,
        ContentType: 'application/octet-stream',
      }),
    );
  }

  public async getBackup(key: string): Promise<Uint8Array | null> {
    try {
      const res = await this.client.send(
        new GetObjectCommand({
          Bucket: this.bucket,
          Key: key,
        }),
      );
      if (!res.Body) {
        return null;
      }
      const bytes = await res.Body.transformToByteArray();
      return new Uint8Array(bytes);
    } catch (err) {
      const code = (err as { name?: string; $metadata?: { httpStatusCode?: number } }).name;
      const status = (err as { $metadata?: { httpStatusCode?: number } }).$metadata
        ?.httpStatusCode;
      if (code === 'NoSuchKey' || status === 404) {
        return null;
      }
      throw err;
    }
  }

  public async listBackups(prefix: string): Promise<StoredBackupObject[]> {
    const items: StoredBackupObject[] = [];
    let continuationToken: string | undefined;

    do {
      const res = await this.client.send(
        new ListObjectsV2Command({
          Bucket: this.bucket,
          Prefix: prefix,
          ContinuationToken: continuationToken,
        }),
      );

      for (const obj of res.Contents ?? []) {
        if (!obj.Key) {
          continue;
        }
        items.push({
          key: obj.Key,
          sizeBytes: Number(obj.Size ?? 0),
          lastModified: (obj.LastModified ?? new Date(0)).toISOString(),
        });
      }

      continuationToken = res.IsTruncated ? res.NextContinuationToken : undefined;
    } while (continuationToken);

    items.sort((a, b) => b.key.localeCompare(a.key));
    return items;
  }

  public async deleteBackup(key: string): Promise<void> {
    await this.client.send(
      new DeleteObjectCommand({
        Bucket: this.bucket,
        Key: key,
      }),
    );
  }
}

/**
 * Local filesystem backup storage adapter for dev environments or single-box local snapshots.
 */
export class LocalDiskBackupStorageAdapter implements BackupStorageAdapter {
  private readonly rootDir: string;

  constructor(rootDir: string) {
    this.rootDir = path.resolve(rootDir);
  }

  private resolveSafePath(key: string): string {
    const normalized = key.replace(/^\/+/, '');
    const resolved = path.resolve(this.rootDir, normalized);
    if (!resolved.startsWith(`${this.rootDir}${path.sep}`)) {
      throw new Error('Invalid backup key path traversal attempt.');
    }
    return resolved;
  }

  public async putBackup(key: string, bytes: Uint8Array): Promise<void> {
    const target = this.resolveSafePath(key);
    await fs.mkdir(path.dirname(target), { recursive: true });
    const tmp = `${target}.tmp-${process.pid}-${Date.now()}`;
    await fs.writeFile(tmp, bytes, { mode: 0o600 });
    await fs.rename(tmp, target);
  }

  public async getBackup(key: string): Promise<Uint8Array | null> {
    const target = this.resolveSafePath(key);
    try {
      const buf = await fs.readFile(target);
      return new Uint8Array(buf);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw err;
    }
  }

  public async listBackups(prefix: string): Promise<StoredBackupObject[]> {
    const results: StoredBackupObject[] = [];
    const walk = async (dir: string): Promise<void> => {
      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
          return;
        }
        throw err;
      }

      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          await walk(full);
        } else if (entry.isFile()) {
          const relKey = path.relative(this.rootDir, full).split(path.sep).join('/');
          if (relKey.startsWith(prefix)) {
            const stat = await fs.stat(full);
            results.push({
              key: relKey,
              sizeBytes: stat.size,
              lastModified: stat.mtime.toISOString(),
            });
          }
        }
      }
    };

    await walk(this.rootDir);
    results.sort((a, b) => b.key.localeCompare(a.key));
    return results;
  }

  public async deleteBackup(key: string): Promise<void> {
    const target = this.resolveSafePath(key);
    try {
      await fs.unlink(target);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }
  }
}

/**
 * In-memory backup storage adapter for unit & integration tests.
 */
export class MemoryBackupStorageAdapter implements BackupStorageAdapter {
  public readonly objects = new Map<string, { bytes: Uint8Array; lastModified: string }>();

  public async putBackup(key: string, bytes: Uint8Array): Promise<void> {
    this.objects.set(key, {
      bytes: bytes.slice(),
      lastModified: new Date().toISOString(),
    });
  }

  public async getBackup(key: string): Promise<Uint8Array | null> {
    const found = this.objects.get(key);
    return found ? found.bytes.slice() : null;
  }

  public async listBackups(prefix: string): Promise<StoredBackupObject[]> {
    const items: StoredBackupObject[] = [];
    for (const [key, value] of this.objects.entries()) {
      if (key.startsWith(prefix)) {
        items.push({
          key,
          sizeBytes: value.bytes.byteLength,
          lastModified: value.lastModified,
        });
      }
    }
    items.sort((a, b) => b.key.localeCompare(a.key));
    return items;
  }

  public async deleteBackup(key: string): Promise<void> {
    this.objects.delete(key);
  }
}
