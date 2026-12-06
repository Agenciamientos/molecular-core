import { EntryDriverKvStore } from '@earthstar/willow';
import { PayloadDriverIndexedDb } from '@earthstar/willow/browser';
import type { Ed25519KeyPair } from '@molecular/protocol';

import { IndexedDbKvDriver } from './willow/indexeddb-kv-driver.js';
import {
  createMolecularWillowSchemes,
  type MolecularWillowEntry,
} from './willow/schemes.js';
import { WillowSpaceStore } from './willow/willow-space-store.js';

export { IndexedDbKvDriver } from './willow/indexeddb-kv-driver.js';

export interface CreateBrowserWillowSpaceStoreOptions {
  spaceDid: string;
  defaultSigner?: Ed25519KeyPair;
  dbPrefix?: string;
  isAuthorizedWriter?: (authorDid: string, entry: MolecularWillowEntry) => boolean | Promise<boolean>;
  /**
   * Enforce Space Control Log membership on incoming archive imports (default `true`).
   * Ensures direct P2P sync rejects revoked or unauthorized writers just like `/ws/sync`.
   */
  enforceControlLogAuthorization?: boolean;
  /** Maximum future clock skew in milliseconds allowed for remote incoming entries (default 5 min). */
  maxClockSkewMs?: number;
  /** Optional clock provider for deterministic tests. */
  nowMs?: () => number;
}

function safeIdbName(prefix: string, spaceDid: string, suffix: string): string {
  const sanitized = spaceDid.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48);
  return `${prefix}_${sanitized}_${suffix}`;
}

/**
 * Instantiates a browser-persistent WillowSpaceStore backed by IndexedDB
 * (`IndexedDbKvDriver` + `PayloadDriverIndexedDb`).
 * Survives tab reloads and offline edits; cleanly recreates from the blind seeder
 * if mobile Safari evicts IndexedDB after 7 days.
 */
export function createBrowserWillowSpaceStore(
  options: CreateBrowserWillowSpaceStoreOptions,
): WillowSpaceStore {
  const prefix = options.dbPrefix ?? 'molecular_willow_v2';
  const schemes = createMolecularWillowSchemes({
    isAuthorizedWriter: options.isAuthorizedWriter,
  });

  const kvDriver = new IndexedDbKvDriver(safeIdbName(prefix, options.spaceDid, 'kv'));
  const payloadDriver = new PayloadDriverIndexedDb<Uint8Array>(
    safeIdbName(prefix, options.spaceDid, 'payloads'),
    schemes.payload,
  );
  const entryDriver = new EntryDriverKvStore({
    kvDriver,
    namespaceScheme: schemes.namespace,
    subspaceScheme: schemes.subspace,
    pathScheme: schemes.path,
    payloadScheme: schemes.payload,
    fingerprintScheme: schemes.fingerprint,
    getPayloadLength: (digest) => payloadDriver.length(digest),
  });

  return new WillowSpaceStore({
    spaceDid: options.spaceDid,
    defaultSigner: options.defaultSigner,
    entryDriver,
    payloadDriver,
    isAuthorizedWriter: options.isAuthorizedWriter,
    enforceControlLogAuthorization: options.enforceControlLogAuthorization ?? true,
    maxClockSkewMs: options.maxClockSkewMs,
    nowMs: options.nowMs,
  });
}

function deleteIdbDatabase(name: string): Promise<void> {
  return new Promise((resolve) => {
    const idb = globalThis.indexedDB;
    if (!idb) {
      resolve();
      return;
    }
    try {
      const req = idb.deleteDatabase(name);
      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
      req.onblocked = () => resolve();
    } catch {
      resolve();
    }
  });
}

/**
 * Deletes the browser IndexedDB databases (`kv` and `payloads`) for a single Space.
 * Call only after closing any active `WillowSpaceStore` handle for `spaceDid`.
 */
export async function deleteBrowserWillowSpaceStore(
  spaceDid: string,
  dbPrefix = 'molecular_willow_v2',
): Promise<void> {
  await Promise.all([
    deleteIdbDatabase(safeIdbName(dbPrefix, spaceDid, 'kv')),
    deleteIdbDatabase(safeIdbName(dbPrefix, spaceDid, 'payloads')),
  ]);
}
