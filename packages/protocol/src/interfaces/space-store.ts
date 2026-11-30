/**
 * Engine-agnostic Space storage and synchronization contracts (Spec 04).
 * Underlying P2P drivers (Willow, Hypercore/Autobase, or native runtimes)
 * implement SpaceStore without leaking engine-specific types into @molecular/core.
 */

export interface SpaceEntry {
  /** Path within the Space, e.g. "/_meta/control/0001" or "/apps/appointments/2026-12-01-abc". */
  path: string;
  /** Raw payload bytes (plaintext for public-read apps, epoch-encrypted for private apps). */
  bytes: Uint8Array;
  /** Writer Ed25519 did:key. */
  authorDid: string;
  /** Unix timestamp in milliseconds. */
  timestamp: number;
  /** Content hash (base64url SHA-256) for integrity & idempotency. */
  hash: string;
}

export interface ListOptions {
  prefix: string;
  limit?: number;
  reverse?: boolean;
  after?: string;
}

export interface SpaceChangeEvent {
  type: 'put' | 'delete' | 'prune';
  path: string;
  source: 'local' | 'remote';
  entry?: SpaceEntry;
}

export interface StorageMetrics {
  logicalBytes: number;
  physicalBytes: number;
}

export interface SyncTransport {
  readonly id: string;
  readonly kind: 'websocket' | 'webrtc' | 'native' | 'memory';
  send(frame: Uint8Array): Promise<void>;
  onFrame(listener: (frame: Uint8Array) => void): () => void;
  /** Optional error/disconnect signal so sync() rejects promptly instead of hanging. */
  onError?(listener: (error: Error) => void): () => void;
  close(): Promise<void>;
}

export interface SpaceStore {
  readonly spaceDid: string;

  put(path: string, bytes: Uint8Array, meta: { authorDid: string; timestamp?: number }): Promise<SpaceEntry>;
  get(path: string): Promise<SpaceEntry | null>;
  list(options: ListOptions): Promise<SpaceEntry[]>;
  delete(path: string): Promise<void>;

  /** Physically reclaim deleted/superseded bytes to enforce strict storage quotas. */
  prune(prefix?: string): Promise<{ reclaimedBytes: number }>;

  /** Framework-agnostic reactive subscription to local and replicated mutations. */
  subscribe(prefix: string, listener: (event: SpaceChangeEvent) => void): () => void;

  sync(transport: SyncTransport): Promise<void>;
  getStorageMetrics(): Promise<StorageMetrics>;
  exportArchive(): Promise<Uint8Array>;
  importArchive(archive: Uint8Array): Promise<void>;
  close(): Promise<void>;
}

/**
 * Optional Phase 2+ extension for non-persisted real-time traffic
 * (live presence, cursors, real-time multiplayer state).
 */
export interface EphemeralChannel {
  publish(topic: string, bytes: Uint8Array): Promise<void>;
  subscribe(topic: string, listener: (bytes: Uint8Array, peerDid?: string) => void): () => void;
}
