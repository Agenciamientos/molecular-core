import fs from 'node:fs/promises';
import path from 'node:path';

import { DeleteObjectCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';

import type { S3Config } from '../config.js';

export interface ObjectStorageAdapter {
  putObject(options: {
    key: string;
    bytes: Uint8Array;
    contentType: string;
    cacheControl?: string;
  }): Promise<void>;
  deleteObject(key: string): Promise<void>;
}

/**
 * S3 / Backblaze B2 / Cloudflare R2 object storage adapter.
 */
export class S3ObjectStorageAdapter implements ObjectStorageAdapter {
  private readonly client: S3Client;
  private readonly bucket: string;
  private readonly acl?: 'public-read' | 'private';

  constructor(config: S3Config) {
    this.bucket = config.bucket;
    this.acl = config.acl;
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

  public async putObject(options: {
    key: string;
    bytes: Uint8Array;
    contentType: string;
    cacheControl?: string;
  }): Promise<void> {
    await this.client.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: options.key,
        Body: options.bytes,
        ContentType: options.contentType,
        CacheControl: options.cacheControl ?? 'public, max-age=31536000, immutable',
        ...(this.acl ? { ACL: this.acl } : {}),
      }),
    );
  }

  public async deleteObject(key: string): Promise<void> {
    await this.client.send(
      new DeleteObjectCommand({
        Bucket: this.bucket,
        Key: key,
      }),
    );
  }
}

/**
 * Local filesystem object storage adapter for single-box development without S3 credentials.
 */
export class LocalDiskObjectStorageAdapter implements ObjectStorageAdapter {
  private readonly rootDir: string;

  constructor(rootDir: string) {
    this.rootDir = path.resolve(rootDir);
  }

  private resolveSafePath(key: string): string {
    const normalized = key.replace(/^\/+/, '');
    const resolved = path.resolve(this.rootDir, normalized);
    if (!resolved.startsWith(`${this.rootDir}${path.sep}`)) {
      throw new Error('Invalid object storage key path traversal attempt.');
    }
    return resolved;
  }

  public async putObject(options: {
    key: string;
    bytes: Uint8Array;
    contentType: string;
  }): Promise<void> {
    const target = this.resolveSafePath(options.key);
    await fs.mkdir(path.dirname(target), { recursive: true });
    await fs.writeFile(target, options.bytes);
  }

  public async deleteObject(key: string): Promise<void> {
    const target = this.resolveSafePath(key);
    try {
      await fs.unlink(target);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }
  }

  public async readObject(key: string): Promise<Uint8Array | null> {
    const target = this.resolveSafePath(key);
    try {
      const buf = await fs.readFile(target);
      return Uint8Array.from(buf);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw err;
    }
  }
}

/**
 * In-memory object storage adapter for unit & integration tests.
 */
export class MemoryObjectStorageAdapter implements ObjectStorageAdapter {
  public readonly objects = new Map<string, { bytes: Uint8Array; contentType: string }>();

  public async putObject(options: {
    key: string;
    bytes: Uint8Array;
    contentType: string;
  }): Promise<void> {
    this.objects.set(options.key, {
      bytes: options.bytes.slice(),
      contentType: options.contentType,
    });
  }

  public async deleteObject(key: string): Promise<void> {
    this.objects.delete(key);
  }
}
