import {
  bytesToUtf8,
  type EphemeralChannel,
  utf8ToBytes,
} from '@molecular/protocol';
import { sha256 } from '@noble/hashes/sha2';
import { bytesToHex } from '@noble/hashes/utils';

import { computeSha256Hex, type FileRecord } from './files-app.js';
import type { LocalFileStorage } from './local-file-storage.js';

export const FILES_PRESENCE_TOPIC = 'files.presence';
export const FILES_CHUNK_REQ_TOPIC = 'files.chunk-req';
export const FILES_CHUNK_RES_TOPIC = 'files.chunk-res';

const CHUNK_STATUS_OK = 0;
const CHUNK_STATUS_NOT_FOUND = 1;
const DEFAULT_CONCURRENCY = 4;
const DEFAULT_CHUNK_TIMEOUT_MS = 10_000;
const MAX_CHUNKS_PER_REQ_RETRIES = 3;
const MAX_HASHES_PER_PRESENCE_MSG = 1_000;
const EMPTY_SHA256_HEX = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/**
 * Minimal peer-addressed binary transport contract satisfied by WebRtcP2pTransport.
 */
export interface P2pFileTransport {
  readonly peerId: string;
  getConnectedPeerIds(): string[];
  sendToPeer(remotePeerId: string, topic: string, bytes: Uint8Array): boolean;
  onDirectMessage(
    topic: string,
    listener: (bytes: Uint8Array, peerId: string) => void,
  ): () => void;
  onStatusChange(
    listener: (status: { state: string; connectedPeerCount: number }) => void,
  ): () => void;
}

export interface FileTransferProgress {
  sha256: string;
  fileName: string;
  status: 'fetching' | 'verifying' | 'completed' | 'failed' | 'cancelled';
  bytesReceived: number;
  totalBytes: number;
  chunksReceived: number;
  totalChunks: number;
  error?: string;
}

/**
 * Sequential byte sink for direct P2P downloads that bypass local OPFS/P2P Disk storage.
 */
export interface DirectFileDownloadSink {
  /** Receives verified-length chunks in strict sequential order (`0, 1, 2, ...`). */
  writeChunk(bytes: Uint8Array): Promise<void>;
  /** Called only after all chunks are written and the full SHA-256 digest matches. */
  close(): Promise<void>;
  /** Called on cancellation, network error, or SHA-256 verification failure. */
  abort(reason?: Error): Promise<void>;
}

export interface SpaceFileTransferEngineOptions {
  spaceDid: string;
  storage: LocalFileStorage;
  ephemeral: EphemeralChannel;
  transport: P2pFileTransport;
  /** Number of concurrent in-flight chunk requests per transfer. Default: 4. */
  concurrency?: number;
  /** Per-chunk response timeout in ms. Default: 10000. */
  chunkTimeoutMs?: number;
}

type PresenceMessage =
  | {
      v: 1;
      type: 'have';
      peerId: string;
      hashes: string[];
      batchIndex?: number;
      batchCount?: number;
    }
  | { v: 1; type: 'who-has'; peerId: string };

interface ChunkRequestMessage {
  reqId: string;
  sha256: string;
  chunkIndex: number;
  chunkSize: number;
}

interface PendingChunkRequest {
  resolve: (bytes: Uint8Array) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  expectedChunkIndex: number;
}

function encodeChunkResponse(
  status: number,
  reqId: string,
  chunkIndex: number,
  data: Uint8Array,
): Uint8Array {
  const reqIdBytes = utf8ToBytes(reqId);
  if (reqIdBytes.byteLength === 0 || reqIdBytes.byteLength > 255) {
    throw new Error('Invalid reqId length.');
  }
  const out = new Uint8Array(2 + reqIdBytes.byteLength + 4 + data.byteLength);
  out[0] = status;
  out[1] = reqIdBytes.byteLength;
  out.set(reqIdBytes, 2);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(2 + reqIdBytes.byteLength, chunkIndex >>> 0, false);
  out.set(data, 2 + reqIdBytes.byteLength + 4);
  return out;
}

function decodeChunkResponse(
  bytes: Uint8Array,
): { status: number; reqId: string; chunkIndex: number; data: Uint8Array } | null {
  if (bytes.byteLength < 7) {
    return null;
  }
  const status = bytes[0]!;
  const reqIdLen = bytes[1]!;
  if (reqIdLen === 0 || 2 + reqIdLen + 4 > bytes.byteLength) {
    return null;
  }
  const reqId = bytesToUtf8(bytes.subarray(2, 2 + reqIdLen));
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunkIndex = view.getUint32(2 + reqIdLen, false);
  const data = bytes.subarray(2 + reqIdLen + 4);
  return { status, reqId, chunkIndex, data };
}

/**
 * Coordinates seeder presence and chunked P2P file transfers over WebRTC
 * between Browser P2P Disks (OPFS) inside a Molecular Space.
 */
export class SpaceFileTransferEngine {
  private readonly spaceDid: string;
  private readonly storage: LocalFileStorage;
  private readonly ephemeral: EphemeralChannel;
  private readonly transport: P2pFileTransport;
  private readonly concurrency: number;
  private readonly chunkTimeoutMs: number;

  /** Map of remotePeerId -> Set<sha256> that peer has announced */
  private readonly peerHashes = new Map<string, Set<string>>();
  private readonly seederListeners = new Set<() => void>();
  private readonly pendingRequests = new Map<string, PendingChunkRequest>();
  private readonly activeControllers = new Map<string, AbortController>();

  private unsubs: Array<() => void> = [];
  private started = false;
  private closed = false;
  private reqCounter = 0;

  constructor(options: SpaceFileTransferEngineOptions) {
    this.spaceDid = options.spaceDid;
    this.storage = options.storage;
    this.ephemeral = options.ephemeral;
    this.transport = options.transport;
    this.concurrency = Math.max(1, options.concurrency ?? DEFAULT_CONCURRENCY);
    this.chunkTimeoutMs = Math.max(500, options.chunkTimeoutMs ?? DEFAULT_CHUNK_TIMEOUT_MS);
  }

  public async start(): Promise<void> {
    if (this.closed || this.started) {
      return;
    }
    this.started = true;

    this.unsubs.push(
      this.ephemeral.subscribe(FILES_PRESENCE_TOPIC, (bytes) => {
        void this.handlePresenceMessage(bytes);
      }),
    );

    this.unsubs.push(
      this.transport.onDirectMessage(FILES_CHUNK_REQ_TOPIC, (bytes, peerId) => {
        void this.handleChunkRequest(bytes, peerId);
      }),
    );

    this.unsubs.push(
      this.transport.onDirectMessage(FILES_CHUNK_RES_TOPIC, (bytes) => {
        this.handleChunkResponse(bytes);
      }),
    );

    this.unsubs.push(
      this.transport.onStatusChange(() => {
        this.pruneDisconnectedPeers();
        void this.announceLocalFiles();
        void this.requestSeederInventory();
      }),
    );

    await this.announceLocalFiles();
    await this.requestSeederInventory();
  }

  public async announceLocalFiles(): Promise<void> {
    if (this.closed) {
      return;
    }
    const localFiles = await this.storage.listFiles(this.spaceDid);
    const hashes = localFiles.map((f) => f.sha256);

    if (hashes.length <= MAX_HASHES_PER_PRESENCE_MSG) {
      const msg: PresenceMessage = {
        v: 1,
        type: 'have',
        peerId: this.transport.peerId,
        hashes,
      };
      try {
        await this.ephemeral.publish(FILES_PRESENCE_TOPIC, utf8ToBytes(JSON.stringify(msg)));
      } catch {
        // Presence publish is best-effort
      }
      return;
    }

    const batchCount = Math.ceil(hashes.length / MAX_HASHES_PER_PRESENCE_MSG);
    for (let batchIndex = 0; batchIndex < batchCount; batchIndex += 1) {
      const slice = hashes.slice(
        batchIndex * MAX_HASHES_PER_PRESENCE_MSG,
        (batchIndex + 1) * MAX_HASHES_PER_PRESENCE_MSG,
      );
      const msg: PresenceMessage = {
        v: 1,
        type: 'have',
        peerId: this.transport.peerId,
        hashes: slice,
        batchIndex,
        batchCount,
      };
      try {
        await this.ephemeral.publish(FILES_PRESENCE_TOPIC, utf8ToBytes(JSON.stringify(msg)));
      } catch {
        // Presence publish is best-effort
      }
    }
  }

  public async requestSeederInventory(): Promise<void> {
    if (this.closed) {
      return;
    }
    const msg: PresenceMessage = {
      v: 1,
      type: 'who-has',
      peerId: this.transport.peerId,
    };
    try {
      await this.ephemeral.publish(FILES_PRESENCE_TOPIC, utf8ToBytes(JSON.stringify(msg)));
    } catch {
      // Best-effort
    }
  }

  /**
   * Returns connected WebRTC peerIds currently seeding the given sha256 hash.
   */
  public getSeedersForHash(sha256: string): string[] {
    const target = sha256.toLowerCase();
    const connected = new Set(this.transport.getConnectedPeerIds());
    const result: string[] = [];
    for (const [peerId, hashes] of this.peerHashes.entries()) {
      if (connected.has(peerId) && hashes.has(target)) {
        result.push(peerId);
      }
    }
    return result;
  }

  public onSeedersChange(listener: () => void): () => void {
    this.seederListeners.add(listener);
    return () => {
      this.seederListeners.delete(listener);
    };
  }

  public isFetching(sha256: string): boolean {
    return this.activeControllers.has(sha256.toLowerCase());
  }

  public cancelTransfer(sha256: string): void {
    const key = sha256.toLowerCase();
    const controller = this.activeControllers.get(key);
    if (controller) {
      controller.abort();
      this.activeControllers.delete(key);
    }
  }

  /**
   * Fetches a file from online connected Space seeders into the local Browser P2P Disk,
   * verifies its full SHA-256 digest, and immediately begins seeding it to other members.
   */
  public async fetchFile(
    record: FileRecord,
    onProgress?: (progress: FileTransferProgress) => void,
  ): Promise<void> {
    const hash = record.sha256.toLowerCase();
    if (this.closed) {
      throw new Error('File transfer engine is closed.');
    }
    if (this.activeControllers.has(hash)) {
      throw new Error('This file is already being fetched.');
    }

    // Handle 0-byte files directly without network transfer
    if (record.sizeBytes === 0) {
      if (hash !== EMPTY_SHA256_HEX) {
        throw new Error('File integrity check failed for empty file.');
      }
      await this.storage.putFile(this.spaceDid, hash, new Uint8Array(0));
      onProgress?.({
        sha256: hash,
        fileName: record.name,
        status: 'completed',
        bytesReceived: 0,
        totalBytes: 0,
        chunksReceived: 0,
        totalChunks: 0,
      });
      await this.announceLocalFiles();
      return;
    }

    const controller = new AbortController();
    this.activeControllers.set(hash, controller);
    const totalChunks = Math.ceil(record.sizeBytes / record.chunkSize);
    let chunksReceived = 0;
    let bytesReceived = 0;

    const emit = (status: FileTransferProgress['status'], error?: string) => {
      onProgress?.({
        sha256: hash,
        fileName: record.name,
        status,
        bytesReceived,
        totalBytes: record.sizeBytes,
        chunksReceived,
        totalChunks,
        ...(error ? { error } : {}),
      });
    };

    const initialSeeders = this.getSeedersForHash(hash);
    if (initialSeeders.length === 0) {
      this.activeControllers.delete(hash);
      const err = new Error('No online Space members are currently seeding this file.');
      emit('failed', err.message);
      throw err;
    }

    const session = await this.storage.beginWrite(this.spaceDid, hash, record.sizeBytes);
    emit('fetching');

    try {
      let nextChunkIndex = 0;
      let workerError: Error | null = null;

      const worker = async (): Promise<void> => {
        while (!workerError && !controller.signal.aborted) {
          const chunkIndex = nextChunkIndex;
          if (chunkIndex >= totalChunks) {
            return;
          }
          nextChunkIndex += 1;

          const expectedLen = Math.min(
            record.chunkSize,
            record.sizeBytes - chunkIndex * record.chunkSize,
          );
          const chunkBytes = await this.requestChunkWithRetry(
            hash,
            chunkIndex,
            record.chunkSize,
            expectedLen,
            controller.signal,
          );

          if (controller.signal.aborted) {
            return;
          }

          await session.writeChunk(chunkIndex * record.chunkSize, chunkBytes);
          chunksReceived += 1;
          bytesReceived += chunkBytes.byteLength;
          emit('fetching');
        }
      };

      const workerCount = Math.min(this.concurrency, totalChunks);
      const results = await Promise.allSettled(
        Array.from({ length: workerCount }, () => worker()),
      );

      for (const r of results) {
        if (r.status === 'rejected') {
          workerError = r.reason instanceof Error ? r.reason : new Error(String(r.reason));
          break;
        }
      }

      if (controller.signal.aborted) {
        await session.abort();
        emit('cancelled');
        throw new Error('Transfer cancelled.');
      }

      if (workerError) {
        await session.abort();
        emit('failed', workerError.message);
        throw workerError;
      }

      emit('verifying');
      await session.commit();

      let actualSha256: string | null = null;
      if (typeof this.storage.computeSha256 === 'function') {
        actualSha256 = await this.storage.computeSha256(this.spaceDid, hash);
      } else {
        const blob = await this.storage.getFileBlob(this.spaceDid, hash, record.mimeType);
        if (!blob) {
          throw new Error('Failed to read fetched file from local P2P Disk.');
        }
        actualSha256 = await computeSha256Hex(blob);
      }
      if (!actualSha256 || actualSha256.toLowerCase() !== hash) {
        await this.storage.deleteFile(this.spaceDid, hash);
        throw new Error('File integrity check failed (SHA-256 mismatch).');
      }

      emit('completed');
      await this.announceLocalFiles();
    } catch (err) {
      if (!controller.signal.aborted) {
        await session.abort().catch(() => {});
        const message = err instanceof Error ? err.message : String(err);
        emit('failed', message);
      }
      throw err;
    } finally {
      this.activeControllers.delete(hash);
    }
  }

  /**
   * Streams a file directly from online connected Space seeders into an arbitrary
   * sequential `DirectFileDownloadSink` (e.g., browser File System Access API or
   * Service Worker streaming download) without writing to local Browser P2P Disk.
   *
   * Uses a bounded prefetch window (~`concurrency` chunks in memory) and verifies
   * the full incremental SHA-256 digest before flushing the final chunk and closing.
   */
  public async streamFile(
    record: FileRecord,
    sink: DirectFileDownloadSink,
    onProgress?: (progress: FileTransferProgress) => void,
  ): Promise<void> {
    const hash = record.sha256.toLowerCase();
    if (this.closed) {
      const err = new Error('File transfer engine is closed.');
      await sink.abort(err).catch(() => {});
      throw err;
    }
    if (this.activeControllers.has(hash)) {
      const err = new Error('This file is already being fetched.');
      await sink.abort(err).catch(() => {});
      throw err;
    }

    if (record.sizeBytes === 0) {
      if (hash !== EMPTY_SHA256_HEX) {
        const err = new Error('File integrity check failed for empty file.');
        await sink.abort(err).catch(() => {});
        throw err;
      }
      await sink.close();
      onProgress?.({
        sha256: hash,
        fileName: record.name,
        status: 'completed',
        bytesReceived: 0,
        totalBytes: 0,
        chunksReceived: 0,
        totalChunks: 0,
      });
      return;
    }

    const controller = new AbortController();
    this.activeControllers.set(hash, controller);
    const totalChunks = Math.ceil(record.sizeBytes / record.chunkSize);
    let chunksReceived = 0;
    let bytesReceived = 0;

    const emit = (status: FileTransferProgress['status'], error?: string) => {
      onProgress?.({
        sha256: hash,
        fileName: record.name,
        status,
        bytesReceived,
        totalBytes: record.sizeBytes,
        chunksReceived,
        totalChunks,
        ...(error ? { error } : {}),
      });
    };

    const initialSeeders = this.getSeedersForHash(hash);
    if (initialSeeders.length === 0) {
      this.activeControllers.delete(hash);
      const err = new Error('No online Space members are currently seeding this file.');
      await sink.abort(err).catch(() => {});
      emit('failed', err.message);
      throw err;
    }

    emit('fetching');

    const inFlight = new Map<number, Promise<Uint8Array>>();
    const schedule = (idx: number) => {
      if (idx >= totalChunks || inFlight.has(idx) || controller.signal.aborted) {
        return;
      }
      const expectedLen = Math.min(record.chunkSize, record.sizeBytes - idx * record.chunkSize);
      const promise = this.requestChunkWithRetry(
        hash,
        idx,
        record.chunkSize,
        expectedLen,
        controller.signal,
      );
      // Prevent unhandled rejection if an earlier chunk fails first
      promise.catch(() => {});
      inFlight.set(idx, promise);
    };

    try {
      const prefetchWindow = Math.min(this.concurrency, totalChunks);
      for (let i = 0; i < prefetchWindow; i += 1) {
        schedule(i);
      }

      const hasher = sha256.create();

      for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex += 1) {
        if (controller.signal.aborted) {
          throw new Error('Transfer cancelled.');
        }
        const pendingChunk = inFlight.get(chunkIndex);
        if (!pendingChunk) {
          throw new Error(`Missing scheduled chunk ${chunkIndex}.`);
        }
        const chunkBytes = await pendingChunk;
        inFlight.delete(chunkIndex);

        if (controller.signal.aborted) {
          throw new Error('Transfer cancelled.');
        }

        // Keep prefetch window filled ahead of the writer
        schedule(chunkIndex + prefetchWindow);

        hasher.update(chunkBytes);
        chunksReceived += 1;
        bytesReceived += chunkBytes.byteLength;

        if (chunkIndex < totalChunks - 1) {
          await sink.writeChunk(chunkBytes);
          emit('fetching');
        } else {
          // Verify full SHA-256 BEFORE writing the final chunk so streaming downloads
          // abort cleanly instead of finishing a corrupt file.
          emit('verifying');
          const actualSha256 = bytesToHex(hasher.digest()).toLowerCase();
          if (actualSha256 !== hash) {
            throw new Error('File integrity check failed (SHA-256 mismatch).');
          }
          await sink.writeChunk(chunkBytes);
          await sink.close();
          emit('completed');
        }
      }
    } catch (err) {
      controller.abort();
      const normalized = err instanceof Error ? err : new Error(String(err));
      await sink.abort(normalized).catch(() => {});
      if (normalized.message === 'Transfer cancelled.' || /aborted/i.test(normalized.message)) {
        emit('cancelled');
      } else {
        emit('failed', normalized.message);
      }
      throw normalized;
    } finally {
      inFlight.clear();
      this.activeControllers.delete(hash);
    }
  }

  public close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    for (const controller of this.activeControllers.values()) {
      controller.abort();
    }
    this.activeControllers.clear();

    for (const [reqId, pending] of this.pendingRequests.entries()) {
      clearTimeout(pending.timer);
      pending.reject(new Error('File transfer engine closed.'));
      this.pendingRequests.delete(reqId);
    }

    for (const unsub of this.unsubs) {
      unsub();
    }
    this.unsubs = [];
    this.peerHashes.clear();
    this.seederListeners.clear();
  }

  private async requestChunkWithRetry(
    sha256: string,
    chunkIndex: number,
    chunkSize: number,
    expectedLen: number,
    signal: AbortSignal,
  ): Promise<Uint8Array> {
    let lastError: Error = new Error('No online seeders available.');
    for (let attempt = 0; attempt < MAX_CHUNKS_PER_REQ_RETRIES; attempt += 1) {
      if (signal.aborted) {
        throw new Error('Transfer cancelled.');
      }
      const seeders = this.getSeedersForHash(sha256);
      if (seeders.length === 0) {
        throw new Error('Seeder disconnected before the transfer finished.');
      }
      const peerId = seeders[(chunkIndex + attempt) % seeders.length]!;
      try {
        const bytes = await this.requestSingleChunk(peerId, sha256, chunkIndex, chunkSize, signal);
        if (bytes.byteLength !== expectedLen) {
          throw new Error(
            `Unexpected chunk size for chunk ${chunkIndex} (got ${bytes.byteLength}, expected ${expectedLen}).`,
          );
        }
        return bytes;
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));
        if (signal.aborted) {
          throw lastError;
        }
      }
    }
    throw lastError;
  }

  private requestSingleChunk(
    peerId: string,
    sha256: string,
    chunkIndex: number,
    chunkSize: number,
    signal: AbortSignal,
  ): Promise<Uint8Array> {
    return new Promise<Uint8Array>((resolve, reject) => {
      if (signal.aborted) {
        reject(new Error('Transfer cancelled.'));
        return;
      }
      this.reqCounter = (this.reqCounter + 1) >>> 0;
      const reqId = `${this.reqCounter.toString(36)}-${chunkIndex.toString(36)}`;

      const onAbort = () => {
        const pending = this.pendingRequests.get(reqId);
        if (pending) {
          clearTimeout(pending.timer);
          this.pendingRequests.delete(reqId);
          reject(new Error('Transfer cancelled.'));
        }
      };

      const timer = setTimeout(() => {
        this.pendingRequests.delete(reqId);
        signal.removeEventListener('abort', onAbort);
        reject(new Error(`Chunk ${chunkIndex} timed out from peer ${peerId}.`));
      }, this.chunkTimeoutMs);

      this.pendingRequests.set(reqId, {
        expectedChunkIndex: chunkIndex,
        timer,
        resolve: (bytes) => {
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          resolve(bytes);
        },
        reject: (err) => {
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          reject(err);
        },
      });

      signal.addEventListener('abort', onAbort, { once: true });

      const req: ChunkRequestMessage = { reqId, sha256, chunkIndex, chunkSize };
      const sent = this.transport.sendToPeer(
        peerId,
        FILES_CHUNK_REQ_TOPIC,
        utf8ToBytes(JSON.stringify(req)),
      );
      if (!sent) {
        this.pendingRequests.delete(reqId);
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
        reject(new Error(`Peer ${peerId} is no longer connected.`));
      }
    });
  }

  private async handlePresenceMessage(bytes: Uint8Array): Promise<void> {
    if (this.closed) {
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(bytesToUtf8(bytes));
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object') {
      return;
    }
    const msg = parsed as Record<string, unknown>;
    if (msg.v !== 1 || typeof msg.peerId !== 'string' || msg.peerId === this.transport.peerId) {
      return;
    }

    if (msg.type === 'who-has') {
      await this.announceLocalFiles();
      return;
    }

    if (msg.type === 'have' && Array.isArray(msg.hashes)) {
      const batchIndex = typeof msg.batchIndex === 'number' && Number.isInteger(msg.batchIndex)
        ? msg.batchIndex
        : 0;
      const validHashes =
        batchIndex > 0
          ? new Set(this.peerHashes.get(msg.peerId) ?? [])
          : new Set<string>();
      for (const h of msg.hashes) {
        if (typeof h === 'string' && /^[0-9a-f]{64}$/i.test(h)) {
          validHashes.add(h.toLowerCase());
        }
      }
      this.peerHashes.set(msg.peerId, validHashes);
      this.notifySeedersChanged();
    }
  }

  private async handleChunkRequest(bytes: Uint8Array, peerId: string): Promise<void> {
    if (this.closed) {
      return;
    }
    let req: Partial<ChunkRequestMessage>;
    try {
      req = JSON.parse(bytesToUtf8(bytes)) as Partial<ChunkRequestMessage>;
    } catch {
      return;
    }
    if (
      typeof req.reqId !== 'string' ||
      req.reqId.length === 0 ||
      req.reqId.length > 64 ||
      typeof req.sha256 !== 'string' ||
      !/^[0-9a-f]{64}$/i.test(req.sha256) ||
      typeof req.chunkIndex !== 'number' ||
      !Number.isInteger(req.chunkIndex) ||
      req.chunkIndex < 0 ||
      typeof req.chunkSize !== 'number' ||
      !Number.isInteger(req.chunkSize) ||
      req.chunkSize < 1 ||
      req.chunkSize > 262_144
    ) {
      return;
    }

    const offset = req.chunkIndex * req.chunkSize;
    const chunk = await this.storage.readChunk(
      this.spaceDid,
      req.sha256.toLowerCase(),
      offset,
      req.chunkSize,
    );
    if (!chunk) {
      this.transport.sendToPeer(
        peerId,
        FILES_CHUNK_RES_TOPIC,
        encodeChunkResponse(CHUNK_STATUS_NOT_FOUND, req.reqId, req.chunkIndex, new Uint8Array(0)),
      );
      return;
    }

    this.transport.sendToPeer(
      peerId,
      FILES_CHUNK_RES_TOPIC,
      encodeChunkResponse(CHUNK_STATUS_OK, req.reqId, req.chunkIndex, chunk),
    );
  }

  private handleChunkResponse(bytes: Uint8Array): void {
    const decoded = decodeChunkResponse(bytes);
    if (!decoded) {
      return;
    }
    const pending = this.pendingRequests.get(decoded.reqId);
    if (!pending) {
      return;
    }
    this.pendingRequests.delete(decoded.reqId);
    if (decoded.status !== CHUNK_STATUS_OK) {
      pending.reject(new Error(`Seeder could not provide chunk ${decoded.chunkIndex}.`));
      return;
    }
    if (decoded.chunkIndex !== pending.expectedChunkIndex) {
      pending.reject(new Error(`Mismatched chunk index in response (${decoded.chunkIndex}).`));
      return;
    }
    pending.resolve(decoded.data.slice());
  }

  private pruneDisconnectedPeers(): void {
    const connected = new Set(this.transport.getConnectedPeerIds());
    let changed = false;
    for (const peerId of [...this.peerHashes.keys()]) {
      if (!connected.has(peerId)) {
        this.peerHashes.delete(peerId);
        changed = true;
      }
    }
    if (changed) {
      this.notifySeedersChanged();
    }
  }

  private notifySeedersChanged(): void {
    for (const listener of [...this.seederListeners]) {
      listener();
    }
  }
}
