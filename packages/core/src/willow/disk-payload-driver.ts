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

function digestsEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export class PayloadIntegrityError extends Error {
  public readonly expectedHex: string;
  public readonly actualHex: string;
  public readonly filePath: string;

  constructor(filePath: string, expectedHex: string, actualHex: string) {
    super(
      `Payload integrity check failed for "${filePath}": expected SHA-256 ${expectedHex}, got ${actualHex}.`,
    );
    this.name = 'PayloadIntegrityError';
    this.filePath = filePath;
    this.expectedHex = expectedHex;
    this.actualHex = actualHex;
  }
}

export interface DiskPayloadDriverOptions {
  /**
   * When `false` (default), `get()` verifies the on-disk file's SHA-256 digest against the
   * requested `payloadHash` and throws a `PayloadIntegrityError` on mismatch so disk corruption
   * is surfaced immediately.
   *
   * Set to `true` to treat corrupt on-disk payloads as missing (`undefined`) so a clean peer can
   * re-sync and self-heal them — note that enabling self-healing can mask underlying disk
   * corruption and make diagnosis more confusing.
   */
  selfHealCorruptPayloads?: boolean;
}

function spaceDirName(spaceDid: string): string {
  return crypto.createHash('sha256').update(spaceDid).digest('hex').slice(0, 32);
}

/**
 * Disk-backed content-addressed PayloadDriver for Node 22 persistence.
 * Stores each Willow payload as a separate file on disk so prefix pruning physically
 * unlinks files and immediately frees disk space.
 */
export class DiskPayloadDriver implements PayloadDriver<Uint8Array> {
  public readonly directory: string;
  private readonly payloadScheme: PayloadScheme<Uint8Array>;
  private readonly selfHealCorruptPayloads: boolean;
  private readonly partials = new Map<string, Uint8Array>();

  constructor(
    payloadsRootDir: string,
    spaceDid: string,
    payloadScheme: PayloadScheme<Uint8Array>,
    options: DiskPayloadDriverOptions = {},
  ) {
    this.directory = path.join(payloadsRootDir, spaceDirName(spaceDid));
    this.payloadScheme = payloadScheme;
    this.selfHealCorruptPayloads = options.selfHealCorruptPayloads ?? false;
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
    const expectedDigest = this.payloadScheme.encode(payloadHash);
    const filePath = this.filePathForDigest(expectedDigest);
    try {
      const buf = await fs.readFile(filePath);
      const bytes = Uint8Array.from(buf);
      const actualDigest = await this.payloadScheme.fromBytes(bytes);
      if (!digestsEqual(actualDigest, expectedDigest)) {
        if (this.selfHealCorruptPayloads) {
          return undefined;
        }
        throw new PayloadIntegrityError(
          filePath,
          digestToHex(expectedDigest),
          digestToHex(actualDigest),
        );
      }
      return this.makePayloadHandle(bytes);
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
   * Computes exact physical payload bytes stored on disk for this Space.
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
