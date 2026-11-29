import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

import { type Payload, type PayloadDriver, type PayloadScheme, ValidationError } from '@earthstar/willow';
import { bytesToUtf8, concatBytes, fromBase64Url, sha256 } from '@molecular/protocol';

async function collectBytes(input: Uint8Array | AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  if (input instanceof Uint8Array) {
    return input;
  }
  const chunks: Uint8Array[] = [];
  for await (const chunk of input) {
    chunks.push(chunk);
  }
  return concatBytes(...chunks);
}

function digestToHex(digest: Uint8Array): string {
  return Buffer.from(digest).toString('hex');
}

function spaceDirName(spaceDid: string): string {
  return crypto.createHash('sha256').update(spaceDid).digest('hex').slice(0, 32);
}

/**
 * Disk-backed content-addressed PayloadDriver for Node 22 blind seeding.
 * Stores each Willow payload as a separate file on NVMe so prefix pruning physically
 * unlinks files and immediately frees disk space.
 */
export class DiskPayloadDriver implements PayloadDriver<Uint8Array> {
  public readonly directory: string;
  private readonly payloadScheme: PayloadScheme<Uint8Array>;
  private readonly partials = new Map<string, Uint8Array>();

  constructor(payloadsRootDir: string, spaceDid: string, payloadScheme: PayloadScheme<Uint8Array>) {
    this.directory = path.join(payloadsRootDir, spaceDirName(spaceDid));
    this.payloadScheme = payloadScheme;
  }

  private filePathForDigest(digest: Uint8Array): string {
    const hex = digestToHex(this.payloadScheme.encode(digest));
    return path.join(this.directory, hex);
  }

  private makePayloadHandle(bytes: Uint8Array): Payload {
    return {
      bytes: async (offset?: number) => {
        if (!offset || offset === 0) {
          return bytes;
        }
        return bytes.slice(offset);
      },
      stream: async (offset?: number) => {
        const slice = !offset || offset === 0 ? bytes : bytes.slice(offset);
        return (async function* () {
          if (slice.byteLength > 0) {
            yield slice;
          }
        })();
      },
      length: async () => BigInt(bytes.byteLength),
    };
  }

  private async writeAtomic(filePath: string, bytes: Uint8Array): Promise<void> {
    await fs.mkdir(this.directory, { recursive: true });
    const tmpPath = `${filePath}.${crypto.randomUUID()}.tmp`;
    await fs.writeFile(tmpPath, bytes);
    await fs.rename(tmpPath, filePath);
  }

  public async get(payloadHash: Uint8Array): Promise<Payload | undefined> {
    const filePath = this.filePathForDigest(payloadHash);
    try {
      const buf = await fs.readFile(filePath);
      return this.makePayloadHandle(Uint8Array.from(buf));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return undefined;
      }
      throw err;
    }
  }

  public async set(payload: Uint8Array | AsyncIterable<Uint8Array>): Promise<{
    digest: Uint8Array;
    length: bigint;
    payload: Payload;
  }> {
    const bytes = await collectBytes(payload);
    const digest = await this.payloadScheme.fromBytes(bytes);
    const filePath = this.filePathForDigest(digest);
    await this.writeAtomic(filePath, bytes);
    return {
      digest,
      length: BigInt(bytes.byteLength),
      payload: this.makePayloadHandle(bytes),
    };
  }

  public async receive(opts: {
    payload: Uint8Array | AsyncIterable<Uint8Array>;
    offset: number;
    expectedLength: bigint;
    expectedDigest: Uint8Array;
  }): Promise<{
    digest: Uint8Array;
    length: bigint;
    commit: (isCompletePayload: boolean) => Promise<void>;
    reject: () => Promise<void>;
  }> {
    const key = digestToHex(this.payloadScheme.encode(opts.expectedDigest));
    const existing = this.partials.get(key) ?? new Uint8Array(0);
    const incoming = await collectBytes(opts.payload);
    const assembled = concatBytes(existing.subarray(0, opts.offset), incoming);
    const digest = await this.payloadScheme.fromBytes(assembled);

    return {
      digest,
      length: BigInt(assembled.byteLength),
      commit: async (isCompletePayload: boolean) => {
        if (isCompletePayload) {
          this.partials.delete(key);
          const filePath = this.filePathForDigest(opts.expectedDigest);
          await this.writeAtomic(filePath, assembled);
        } else {
          this.partials.set(key, assembled);
        }
      },
      reject: async () => {
        this.partials.delete(key);
      },
    };
  }

  public async length(payloadHash: Uint8Array): Promise<bigint> {
    const filePath = this.filePathForDigest(payloadHash);
    try {
      const stat = await fs.stat(filePath);
      return BigInt(stat.size);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return 0n;
      }
      throw err;
    }
  }

  public async erase(digest: Uint8Array): Promise<true | ValidationError> {
    const filePath = this.filePathForDigest(digest);
    try {
      await fs.unlink(filePath);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return new ValidationError('No payload with that digest found.');
      }
      throw err;
    }
  }

  /**
   * Computes exact physical payload bytes stored on NVMe for this Space.
   */
  public async computeDiskBytes(): Promise<number> {
    try {
      const entries = await fs.readdir(this.directory);
      let total = 0;
      for (const name of entries) {
        if (name.endsWith('.tmp')) {
          continue;
        }
        try {
          const stat = await fs.stat(path.join(this.directory, name));
          if (stat.isFile()) {
            total += stat.size;
          }
        } catch {
          // Ignore concurrently unlinked file
        }
      }
      return total;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return 0;
      }
      throw err;
    }
  }

  /**
   * Removes any payload files not in `liveHexDigests` (orphan sweep after prunes/crashes)
   * and returns reclaimed byte count.
   */
  public async sweepOrphans(liveHexDigests: Set<string>): Promise<number> {
    let reclaimed = 0;
    try {
      const entries = await fs.readdir(this.directory);
      for (const name of entries) {
        if (liveHexDigests.has(name)) {
          continue;
        }
        const fullPath = path.join(this.directory, name);
        try {
          const stat = await fs.stat(fullPath);
          await fs.unlink(fullPath);
          reclaimed += stat.size;
        } catch {
          // ignore
        }
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }
    return reclaimed;
  }

  public async purgeAll(): Promise<void> {
    await fs.rm(this.directory, { recursive: true, force: true });
  }
}

/**
 * Computes the complete set of live payload and authToken SHA-256 hex digests from an
 * exported WillowSpaceStore archive and unlinks all unreferenced payload files from disk.
 * Works around an upstream @earthstar/willow@0.6.1 bug where Store.insertEntry() passes an
 * uninvoked async arrow function into Promise.all(), skipping payloadDriver.erase() on prune.
 */
export async function sweepUnreferencedPayloadsFromArchive(
  archiveBytes: Uint8Array,
  payloadDriver: DiskPayloadDriver,
): Promise<number> {
  const archive = JSON.parse(bytesToUtf8(archiveBytes)) as {
    records?: Array<{ payloadBase64: string; authTokenBase64: string }>;
  };

  const liveDigests = new Set<string>();
  for (const record of archive.records ?? []) {
    const payloadBytes = fromBase64Url(record.payloadBase64);
    if (payloadBytes.byteLength > 0) {
      const payloadDigest = await sha256(payloadBytes);
      liveDigests.add(Buffer.from(payloadDigest).toString('hex'));
    }
    const authTokenBytes = fromBase64Url(record.authTokenBase64);
    const tokenDigest = await sha256(authTokenBytes);
    liveDigests.add(Buffer.from(tokenDigest).toString('hex'));
  }

  return payloadDriver.sweepOrphans(liveDigests);
}
