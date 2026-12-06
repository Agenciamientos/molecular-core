import {
  type EntryDriver,
  type PayloadDriver,
  Store,
} from '@earthstar/willow';
import {
  ANY_SUBSPACE,
  type AreaOfInterest,
  OPEN_END,
  orderBytes,
} from '@jsr/earthstar__willow-utils';
import {
  bytesToUtf8,
  type ControlEvent,
  ControlEventSchema,
  decodeEd25519DidKey,
  type Ed25519KeyPair,
  encodeEd25519DidKey,
  fromBase64Url,
  isAuthorScopedPathViolation,
  isWriteBlockedByLock,
  type ListOptions,
  replayControlLog,
  sha256,
  type SpaceChangeEvent,
  type SpaceEntry,
  type SpaceStore,
  type StorageMetrics,
  type SyncTransport,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';

import {
  createMolecularWillowSchemes,
  type MolecularWillowEntry,
  type MolecularWillowSchemes,
  stringPathToWillowPath,
  willowPathToStringPath,
} from './schemes.js';

const ARCHIVE_VERSION = 1;
const ENTRY_METADATA_OVERHEAD_BYTES = 160;
const CONTROL_LOG_PREFIX = '/_meta/control';

export const MAX_UINT64 = 0xffff_ffff_ffff_ffffn;
export const DEFAULT_MAX_CLOCK_SKEW_MS = 5 * 60 * 1000; // 5 minutes

export function isControlLogPath(path: string): boolean {
  return path === CONTROL_LOG_PREFIX || path.startsWith(`${CONTROL_LOG_PREFIX}/`);
}

export function wouldPruneControlLog(prefix: string): boolean {
  return prefix === '/' || prefix === '/_meta' || isControlLogPath(prefix);
}

interface SerializedWillowRecord {
  path: string;
  subspaceDid: string;
  timestamp: string;
  payloadBase64: string;
  authTokenBase64: string;
}

interface WillowArchivePayload {
  version: 1;
  spaceDid: string;
  records: SerializedWillowRecord[];
}

export interface WillowSpaceStoreOptions {
  spaceDid: string;
  defaultSigner?: Ed25519KeyPair;
  entryDriver?: EntryDriver<Uint8Array, Uint8Array, Uint8Array, Uint8Array>;
  payloadDriver?: PayloadDriver<Uint8Array>;
  isAuthorizedWriter?: (authorDid: string, entry: MolecularWillowEntry) => boolean | Promise<boolean>;
  /**
   * When true, `importArchive()` replays `/_meta/control/*` and verifies that every new/updated
   * incoming record is authored by an active, non-revoked Space member (matching server relay
   * authorization for direct P2P sync).
   */
  enforceControlLogAuthorization?: boolean;
  /** Maximum future clock skew in milliseconds allowed for remote incoming entries (default 5 min). */
  maxClockSkewMs?: number;
  /** Optional clock provider for deterministic timestamp validation in tests. */
  nowMs?: () => number;
}

type Subscriber = {
  prefix: string;
  listener: (event: SpaceChangeEvent) => void;
};

async function* singleChunkStream(bytes: Uint8Array): AsyncIterable<Uint8Array> {
  if (bytes.byteLength > 0) {
    yield bytes;
  }
}

function fullAreaOfInterest(pathPrefix: Uint8Array[] = []): AreaOfInterest<Uint8Array> {
  return {
    area: {
      includedSubspaceId: ANY_SUBSPACE,
      pathPrefix,
      timeRange: { start: 0n, end: OPEN_END },
    },
    maxCount: 0,
    maxSize: 0n,
  };
}

function normalizePrefix(prefix: string): string {
  const trimmed = prefix.trim();
  if (trimmed === '' || trimmed === '/') {
    return '/';
  }
  if (!trimmed.startsWith('/')) {
    throw new Error(`Prefix must start with "/", received "${prefix}".`);
  }
  return trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed;
}

function pathMatchesPrefix(path: string, prefix: string): boolean {
  if (prefix === '/') {
    return true;
  }
  return path === prefix || path.startsWith(`${prefix}/`);
}

function isNewerEntry(candidate: MolecularWillowEntry, existing: MolecularWillowEntry): boolean {
  if (candidate.timestamp !== existing.timestamp) {
    return candidate.timestamp > existing.timestamp;
  }
  return orderBytes(candidate.subspaceId, existing.subspaceId) > 0;
}

/**
 * Willow Protocol implementation of Molecular's engine-agnostic SpaceStore (ADR-003).
 * Uses Ed25519 entry signing, SHA-256 payload verification, and native prefix pruning.
 */
export class WillowSpaceStore implements SpaceStore {
  public readonly spaceDid: string;

  private readonly namespaceId: Uint8Array;
  private readonly schemes: MolecularWillowSchemes;
  private readonly store: Store<
    Uint8Array,
    Uint8Array,
    Uint8Array,
    Ed25519KeyPair,
    Uint8Array,
    Uint8Array,
    Uint8Array
  >;
  private defaultSigner?: Ed25519KeyPair;
  private readonly enforceControlLogAuthorization: boolean;
  private readonly maxClockSkewMs: number;
  private readonly nowMs: () => number;
  private readonly subscribers = new Set<Subscriber>();
  private closed = false;

  constructor(options: WillowSpaceStoreOptions) {
    this.spaceDid = options.spaceDid;
    this.namespaceId = decodeEd25519DidKey(options.spaceDid);
    this.defaultSigner = options.defaultSigner;
    this.enforceControlLogAuthorization = options.enforceControlLogAuthorization ?? false;
    this.maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_CLOCK_SKEW_MS;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.schemes = createMolecularWillowSchemes({
      isAuthorizedWriter: options.isAuthorizedWriter,
    });
    this.store = new Store({
      namespace: this.namespaceId,
      schemes: this.schemes,
      ...(options.entryDriver ? { entryDriver: options.entryDriver } : {}),
      ...(options.payloadDriver ? { payloadDriver: options.payloadDriver } : {}),
    });
  }

  public setDefaultSigner(signer: Ed25519KeyPair): void {
    this.defaultSigner = signer;
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error(`WillowSpaceStore for ${this.spaceDid} is closed.`);
    }
  }

  private resolveSigner(authorDid?: string): Ed25519KeyPair {
    if (!this.defaultSigner) {
      throw new Error('No signer configured on WillowSpaceStore.');
    }
    if (authorDid && this.defaultSigner.did !== authorDid) {
      throw new Error(
        `Configured signer (${this.defaultSigner.did}) does not match requested authorDid (${authorDid}).`,
      );
    }
    return this.defaultSigner;
  }

  private async maxTimestampAtPrefix(prefix: string): Promise<bigint> {
    const willowPrefix = stringPathToWillowPath(prefix);
    let maxTs = 0n;
    for await (const [entry] of this.store.query(fullAreaOfInterest(willowPrefix), 'path')) {
      if (entry.timestamp > maxTs) {
        maxTs = entry.timestamp;
      }
    }
    return maxTs;
  }

  private emit(event: SpaceChangeEvent): void {
    for (const sub of this.subscribers) {
      if (
        pathMatchesPrefix(event.path, sub.prefix) ||
        (event.type === 'prune' && pathMatchesPrefix(sub.prefix, event.path))
      ) {
        sub.listener(event);
      }
    }
  }

  private computeNextTimestamp(requestedTs: bigint, existingMaxTs: bigint): bigint {
    if (requestedTs < 0n || requestedTs > MAX_UINT64) {
      throw new RangeError(`Willow timestamp ${requestedTs} is outside uint64 bounds.`);
    }
    if (requestedTs > existingMaxTs) {
      return requestedTs;
    }
    if (existingMaxTs >= MAX_UINT64) {
      throw new RangeError('Willow entry timestamp overflow: path is pinned at uint64 max.');
    }
    return existingMaxTs + 1n;
  }

  public async put(
    path: string,
    bytes: Uint8Array,
    meta: { authorDid: string; timestamp?: number },
  ): Promise<SpaceEntry> {
    this.assertOpen();
    if (bytes.byteLength === 0) {
      throw new Error('Empty 0-byte writes are reserved for deletions; use delete() or prune().');
    }

    const signer = this.resolveSigner(meta.authorDid);
    const willowPath = stringPathToWillowPath(path);
    const normalizedPath = willowPathToStringPath(willowPath);

    if (isControlLogPath(normalizedPath)) {
      const existingControl = await this.get(normalizedPath);
      if (existingControl) {
        const incomingHash = toBase64Url(await sha256(bytes));
        if (incomingHash !== existingControl.hash) {
          throw new Error(
            `Cannot overwrite committed Control Log entry at "${normalizedPath}"; /_meta/control is append-only.`,
          );
        }
      }
    }

    const existingMaxTs = await this.maxTimestampAtPrefix(normalizedPath);
    const requestedTs = BigInt(meta.timestamp ?? this.nowMs());
    const nextTs = this.computeNextTimestamp(requestedTs, existingMaxTs);

    const result = await this.store.set(
      {
        path: willowPath,
        subspace: decodeEd25519DidKey(signer.did),
        payload: bytes,
        timestamp: nextTs,
      },
      signer,
    );

    if (result.kind !== 'success') {
      throw new Error(
        `WillowStore failed to put "${normalizedPath}": ${result.kind} (${'reason' in result ? result.reason : 'unknown'}).`,
      );
    }

    const spaceEntry: SpaceEntry = {
      path: normalizedPath,
      bytes: bytes.slice(),
      authorDid: signer.did,
      timestamp: Number(result.entry.timestamp),
      hash: toBase64Url(result.entry.payloadDigest),
    };

    this.emit({ type: 'put', path: normalizedPath, source: 'local', entry: spaceEntry });
    return spaceEntry;
  }

  public async get(path: string): Promise<SpaceEntry | null> {
    this.assertOpen();
    const willowPath = stringPathToWillowPath(path);
    const normalizedPath = willowPathToStringPath(willowPath);

    let winnerEntry: MolecularWillowEntry | null = null;
    let winnerBytes: Uint8Array | null = null;

    for await (const [entry, payload] of this.store.query(fullAreaOfInterest(willowPath), 'path')) {
      if (willowPathToStringPath(entry.path) !== normalizedPath) {
        continue;
      }
      if (!winnerEntry || isNewerEntry(entry, winnerEntry)) {
        winnerEntry = entry;
        winnerBytes = payload ? await payload.bytes() : new Uint8Array(0);
      }
    }

    if (!winnerEntry || winnerEntry.payloadLength === 0n || !winnerBytes) {
      return null;
    }

    return {
      path: normalizedPath,
      bytes: winnerBytes,
      authorDid: encodeEd25519DidKey(winnerEntry.subspaceId),
      timestamp: Number(winnerEntry.timestamp),
      hash: toBase64Url(winnerEntry.payloadDigest),
    };
  }

  public async list(options: ListOptions): Promise<SpaceEntry[]> {
    this.assertOpen();
    const prefix = normalizePrefix(options.prefix);
    const willowPrefix = stringPathToWillowPath(prefix);

    const latestByPath = new Map<string, { entry: MolecularWillowEntry; bytes: Uint8Array }>();

    for await (const [entry, payload] of this.store.query(fullAreaOfInterest(willowPrefix), 'path')) {
      const entryPath = willowPathToStringPath(entry.path);
      if (!pathMatchesPrefix(entryPath, prefix)) {
        continue;
      }
      const existing = latestByPath.get(entryPath);
      if (!existing || isNewerEntry(entry, existing.entry)) {
        const bytes = payload ? await payload.bytes() : new Uint8Array(0);
        latestByPath.set(entryPath, { entry, bytes });
      }
    }

    let entries: SpaceEntry[] = [];
    for (const [entryPath, { entry, bytes }] of latestByPath.entries()) {
      if (entry.payloadLength === 0n) {
        continue;
      }
      entries.push({
        path: entryPath,
        bytes,
        authorDid: encodeEd25519DidKey(entry.subspaceId),
        timestamp: Number(entry.timestamp),
        hash: toBase64Url(entry.payloadDigest),
      });
    }

    entries.sort((a, b) => (options.reverse ? b.path.localeCompare(a.path) : a.path.localeCompare(b.path)));

    if (options.after) {
      const after = options.after;
      entries = entries.filter((item) =>
        options.reverse ? item.path.localeCompare(after) < 0 : item.path.localeCompare(after) > 0,
      );
    }

    if (options.limit !== undefined) {
      entries = entries.slice(0, options.limit);
    }

    return entries;
  }

  public async delete(path: string): Promise<void> {
    this.assertOpen();
    const signer = this.resolveSigner();
    const willowPath = stringPathToWillowPath(path);
    const normalizedPath = willowPathToStringPath(willowPath);
    if (wouldPruneControlLog(normalizedPath)) {
      throw new Error(
        `Cannot delete Control Log path "${normalizedPath}"; /_meta/control is append-only.`,
      );
    }
    const existingMaxTs = await this.maxTimestampAtPrefix(normalizedPath);
    const nextTs = this.computeNextTimestamp(BigInt(this.nowMs()), existingMaxTs);

    const result = await this.store.set(
      {
        path: willowPath,
        subspace: decodeEd25519DidKey(signer.did),
        payload: new Uint8Array(0),
        timestamp: nextTs,
      },
      signer,
    );

    if (result.kind === 'failure') {
      throw new Error(`WillowStore failed to delete "${normalizedPath}": ${result.message}`);
    }

    this.emit({ type: 'delete', path: normalizedPath, source: 'local' });
  }

  /**
   * Executes Willow prefix pruning at `prefix`, physically deleting all older child entries
   * and their payloads and returning the reclaimed byte count.
   */
  public async prune(prefix = '/'): Promise<{ reclaimedBytes: number }> {
    this.assertOpen();
    const signer = this.resolveSigner();
    const normalizedPrefix = normalizePrefix(prefix);
    if (wouldPruneControlLog(normalizedPrefix)) {
      throw new Error(
        `Cannot prune "${normalizedPrefix}"; /_meta/control is append-only and cannot be pruned.`,
      );
    }
    const willowPrefix = stringPathToWillowPath(normalizedPrefix);

    let bytesBefore = 0;
    let maxTs = 0n;
    for await (const [entry] of this.store.query(fullAreaOfInterest(willowPrefix), 'path')) {
      bytesBefore += Number(entry.payloadLength);
      if (entry.timestamp > maxTs) {
        maxTs = entry.timestamp;
      }
    }

    const pruneTs = this.computeNextTimestamp(BigInt(this.nowMs()), maxTs);

    const result = await this.store.set(
      {
        path: willowPrefix,
        subspace: decodeEd25519DidKey(signer.did),
        payload: new Uint8Array(0),
        timestamp: pruneTs,
      },
      signer,
    );

    if (result.kind === 'failure') {
      throw new Error(`WillowStore failed to prune "${normalizedPrefix}": ${result.message}`);
    }

    let bytesAfter = 0;
    for await (const [entry] of this.store.query(fullAreaOfInterest(willowPrefix), 'path')) {
      bytesAfter += Number(entry.payloadLength);
    }

    const reclaimedBytes = Math.max(0, bytesBefore - bytesAfter);
    this.emit({ type: 'prune', path: normalizedPrefix, source: 'local' });
    return { reclaimedBytes };
  }

  public subscribe(prefix: string, listener: (event: SpaceChangeEvent) => void): () => void {
    const sub: Subscriber = { prefix: normalizePrefix(prefix), listener };
    this.subscribers.add(sub);
    return () => {
      this.subscribers.delete(sub);
    };
  }

  public async getStorageMetrics(): Promise<StorageMetrics> {
    this.assertOpen();
    let logicalBytes = 0;
    let entryCount = 0;

    for await (const [entry] of this.store.query(fullAreaOfInterest(), 'path')) {
      entryCount += 1;
      logicalBytes += Number(entry.payloadLength);
    }

    return {
      logicalBytes,
      physicalBytes: logicalBytes + entryCount * ENTRY_METADATA_OVERHEAD_BYTES,
    };
  }

  /**
   * Serializes all signed entries, Ed25519 authorisation tokens, and payloads into a portable archive.
   */
  public async exportArchive(): Promise<Uint8Array> {
    this.assertOpen();
    const records: SerializedWillowRecord[] = [];

    for await (const [entry, payload, token] of this.store.query(fullAreaOfInterest(), 'path')) {
      const payloadBytes = payload ? await payload.bytes() : new Uint8Array(0);
      records.push({
        path: willowPathToStringPath(entry.path),
        subspaceDid: encodeEd25519DidKey(entry.subspaceId),
        timestamp: entry.timestamp.toString(),
        payloadBase64: toBase64Url(payloadBytes),
        authTokenBase64: toBase64Url(token),
      });
    }

    const archive: WillowArchivePayload = {
      version: ARCHIVE_VERSION,
      spaceDid: this.spaceDid,
      records,
    };
    return utf8ToBytes(JSON.stringify(archive));
  }

  /**
   * Imports and cryptographically verifies signed entries + payloads from a portable archive.
   */
  public async importArchive(archiveBytes: Uint8Array, source: 'local' | 'remote' = 'local'): Promise<void> {
    this.assertOpen();
    const archive = JSON.parse(bytesToUtf8(archiveBytes)) as WillowArchivePayload;
    if (
      archive.version !== ARCHIVE_VERSION ||
      archive.spaceDid !== this.spaceDid ||
      !Array.isArray(archive.records)
    ) {
      throw new Error('Incompatible archive version or spaceDid mismatch.');
    }

    if (archive.records.length === 0) {
      return;
    }

    const maxAllowedRemoteTs =
      source === 'remote' && Number.isFinite(this.maxClockSkewMs)
        ? BigInt(this.nowMs()) + BigInt(Math.max(0, Math.trunc(this.maxClockSkewMs)))
        : null;

    const existingControlEntries = await this.list({ prefix: CONTROL_LOG_PREFIX });
    const existingControlByPath = new Map(existingControlEntries.map((e) => [e.path, e]));

    const decodedRecords: Array<{
      record: SerializedWillowRecord;
      normalizedPath: string;
      willowPath: Uint8Array[];
      subspaceId: Uint8Array;
      timestamp: bigint;
      payloadBytes: Uint8Array;
      payloadDigest: Uint8Array;
      authToken: Uint8Array;
    }> = [];

    const mergedControlByPath = new Map<string, ControlEvent>();
    if (this.enforceControlLogAuthorization) {
      for (const entry of existingControlEntries) {
        mergedControlByPath.set(
          entry.path,
          ControlEventSchema.parse(JSON.parse(bytesToUtf8(entry.bytes))),
        );
      }
    }

    for (const record of archive.records) {
      const payloadBytes = fromBase64Url(record.payloadBase64);
      const payloadDigest = await sha256(payloadBytes);
      const subspaceId = decodeEd25519DidKey(record.subspaceDid);
      const willowPath = stringPathToWillowPath(record.path);
      const normalizedPath = willowPathToStringPath(willowPath);
      const timestamp = BigInt(record.timestamp);
      const authToken = fromBase64Url(record.authTokenBase64);

      if (timestamp < 0n || timestamp > MAX_UINT64) {
        throw new Error(
          `Rejected archive entry at "${normalizedPath}": timestamp ${record.timestamp} is outside uint64 bounds.`,
        );
      }

      if (maxAllowedRemoteTs !== null && timestamp > maxAllowedRemoteTs) {
        throw new Error(
          `Rejected archive entry at "${normalizedPath}": timestamp exceeds allowed future clock skew.`,
        );
      }

      if (payloadBytes.byteLength === 0 && wouldPruneControlLog(normalizedPath)) {
        throw new Error(
          `Rejected archive entry at "${normalizedPath}": Control Log paths under /_meta/control are append-only and cannot be deleted or pruned.`,
        );
      }

      if (isControlLogPath(normalizedPath) && payloadBytes.byteLength > 0) {
        const existingControl = existingControlByPath.get(normalizedPath);
        const incomingHash = toBase64Url(payloadDigest);
        if (existingControl && existingControl.hash !== incomingHash) {
          throw new Error(
            `Rejected archive entry at "${normalizedPath}": cannot overwrite committed Control Log entry.`,
          );
        }
        const parsedControl = ControlEventSchema.parse(JSON.parse(bytesToUtf8(payloadBytes)));
        if (this.enforceControlLogAuthorization) {
          mergedControlByPath.set(normalizedPath, parsedControl);
        }
      }

      decodedRecords.push({
        record,
        normalizedPath,
        willowPath,
        subspaceId,
        timestamp,
        payloadBytes,
        payloadDigest,
        authToken,
      });
    }

    if (this.enforceControlLogAuthorization) {
      if (mergedControlByPath.size === 0) {
        throw new Error(
          `Rejected archive for ${this.spaceDid}: missing Space Control Log (space.genesis).`,
        );
      }

      const sortedEvents = [...mergedControlByPath.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([, ev]) => ev);
      const resultingState = await replayControlLog(sortedEvents);
      if (resultingState.spaceDid !== this.spaceDid) {
        throw new Error('Control log spaceDid does not match target Space.');
      }

      const existingCommittedTsByAuthorPath = new Map<string, bigint>();
      for await (const [entry] of this.store.query(fullAreaOfInterest(), 'path')) {
        const entryPath = willowPathToStringPath(entry.path);
        const authorDid = encodeEd25519DidKey(entry.subspaceId);
        const key = `${entryPath}\0${authorDid}`;
        const prev = existingCommittedTsByAuthorPath.get(key);
        if (prev === undefined || entry.timestamp > prev) {
          existingCommittedTsByAuthorPath.set(key, entry.timestamp);
        }
      }

      for (const item of decodedRecords) {
        const committedTs = existingCommittedTsByAuthorPath.get(
          `${item.normalizedPath}\0${item.record.subspaceDid}`,
        );
        if (committedTs !== undefined && item.timestamp <= committedTs) {
          continue;
        }
        if (
          !resultingState.members.has(item.record.subspaceDid) ||
          resultingState.revokedDids.has(item.record.subspaceDid)
        ) {
          throw new Error(
            `UNAUTHORIZED_WRITER: Writer ${item.record.subspaceDid} is not an active authorized member of ${this.spaceDid}.`,
          );
        }
        if (isWriteBlockedByLock(resultingState, item.record.subspaceDid, item.normalizedPath)) {
          throw new Error(
            `SPACE_LOCKED: Writes to "${item.normalizedPath}" are blocked (${resultingState.lock.mode}).`,
          );
        }
        if (
          isAuthorScopedPathViolation(
            resultingState,
            item.record.subspaceDid,
            item.normalizedPath,
          )
        ) {
          throw new Error(
            `UNAUTHORIZED_WRITER: Writer ${item.record.subspaceDid} cannot modify author-scoped path "${item.normalizedPath}".`,
          );
        }
      }
    }

    for (const item of decodedRecords) {
      const {
        record,
        normalizedPath,
        willowPath,
        subspaceId,
        timestamp,
        payloadBytes,
        payloadDigest,
        authToken,
      } = item;

      const entry: MolecularWillowEntry = {
        namespaceId: this.namespaceId,
        subspaceId,
        path: willowPath,
        timestamp,
        payloadLength: BigInt(payloadBytes.byteLength),
        payloadDigest,
      };

      const entryResult = await this.store.ingestEntry(entry, authToken);
      if (entryResult.kind === 'failure') {
        throw new Error(`Rejected archive entry at "${normalizedPath}": ${entryResult.message}`);
      }
      if (entryResult.kind === 'no_op') {
        continue;
      }

      if (payloadBytes.byteLength > 0) {
        const payloadResult = await this.store.ingestPayload(
          { path: willowPath, subspace: subspaceId, timestamp },
          singleChunkStream(payloadBytes),
        );
        if (payloadResult.kind === 'failure') {
          throw new Error(
            `Rejected archive payload at "${normalizedPath}": ${payloadResult.reason}`,
          );
        }

        this.emit({
          type: 'put',
          path: normalizedPath,
          source,
          entry: {
            path: normalizedPath,
            bytes: payloadBytes,
            authorDid: record.subspaceDid,
            timestamp: Number(timestamp),
            hash: toBase64Url(payloadDigest),
          },
        });
      } else if (entryResult.pruned.length > 0) {
        this.emit({ type: 'prune', path: normalizedPath, source });
      } else {
        this.emit({ type: 'delete', path: normalizedPath, source });
      }
    }
  }

  /**
   * Synchronizes signed entries and prefix prunes over a bidirectional SyncTransport.
   * Rejects promptly on transport errors/disconnects or timeout so callers never hang.
   */
  public async sync(
    transport: SyncTransport,
    options?: { timeoutMs?: number },
  ): Promise<void> {
    this.assertOpen();
    const timeoutMs = options?.timeoutMs ?? 10_000;
    const outgoing = await this.exportArchive();

    let unsubFrame: (() => void) | undefined;
    let unsubError: (() => void) | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let settled = false;

    const cleanup = () => {
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      unsubFrame?.();
      unsubError?.();
    };

    const received = new Promise<Uint8Array>((resolve, reject) => {
      const finishResolve = (frame: Uint8Array) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(frame);
      };
      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };

      unsubFrame = transport.onFrame(finishResolve);
      unsubError = transport.onError?.(finishReject);

      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          finishReject(new Error(`Sync timed out after ${timeoutMs}ms waiting for remote archive.`));
        }, timeoutMs);
      }

      if (settled) {
        cleanup();
      }
    });

    try {
      await transport.send(outgoing);
    } catch (err) {
      cleanup();
      throw err;
    }

    const incoming = await received;
    await this.importArchive(incoming, 'remote');
  }

  public async close(): Promise<void> {
    this.closed = true;
    this.subscribers.clear();
  }
}

/**
 * In-memory paired SyncTransport useful for unit testing and local peer-to-peer convergence.
 */
export function createMemoryTransportPair(): [SyncTransport, SyncTransport] {
  const listenersA = new Set<(frame: Uint8Array) => void>();
  const listenersB = new Set<(frame: Uint8Array) => void>();
  const queueForA: Uint8Array[] = [];
  const queueForB: Uint8Array[] = [];

  const deliver = (
    frame: Uint8Array,
    listeners: Set<(frame: Uint8Array) => void>,
    queue: Uint8Array[],
  ) => {
    const copy = frame.slice();
    if (listeners.size === 0) {
      queue.push(copy);
      return;
    }
    for (const listener of listeners) {
      listener(copy);
    }
  };

  const makeEndpoint = (
    id: string,
    myListeners: Set<(frame: Uint8Array) => void>,
    myQueue: Uint8Array[],
    peerListeners: Set<(frame: Uint8Array) => void>,
    peerQueue: Uint8Array[],
  ): SyncTransport => ({
    id,
    kind: 'memory',
    async send(frame: Uint8Array): Promise<void> {
      deliver(frame, peerListeners, peerQueue);
    },
    onFrame(listener: (frame: Uint8Array) => void): () => void {
      myListeners.add(listener);
      while (myQueue.length > 0) {
        const queued = myQueue.shift();
        if (queued) {
          listener(queued);
        }
      }
      return () => {
        myListeners.delete(listener);
      };
    },
    async close(): Promise<void> {
      myListeners.clear();
      myQueue.length = 0;
    },
  });

  return [
    makeEndpoint('mem-a', listenersA, queueForA, listenersB, queueForB),
    makeEndpoint('mem-b', listenersB, queueForB, listenersA, queueForA),
  ];
}
