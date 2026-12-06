import type { DatabaseSync } from 'node:sqlite';

import { EntryDriverKvStore } from '@earthstar/willow';
import type { Ed25519KeyPair } from '@molecular/protocol';

import { DiskPayloadDriver } from './willow/disk-payload-driver.js';
import {
  createMolecularWillowSchemes,
  type MolecularWillowEntry,
} from './willow/schemes.js';
import { initWillowKvSchema, SqliteKvDriver } from './willow/sqlite-kv-driver.js';
import { WillowSpaceStore } from './willow/willow-space-store.js';

export {
  DiskPayloadDriver,
  type DiskPayloadDriverOptions,
  PayloadIntegrityError,
  sweepUnreferencedPayloadsFromArchive,
} from './willow/disk-payload-driver.js';
export {
  decodeKvKey,
  encodeKvKey,
  initWillowKvSchema,
  SqliteKvDriver,
} from './willow/sqlite-kv-driver.js';

export interface CreateNodeWillowSpaceStoreOptions {
  spaceDid: string;
  db: DatabaseSync;
  payloadsRootDir: string;
  defaultSigner?: Ed25519KeyPair;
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
  /**
   * When `false` (default), `DiskPayloadDriver.get()` throws `PayloadIntegrityError` on
   * SHA-256 mismatch so disk corruption is surfaced loudly. Set to `true` to treat corrupt
   * payloads as missing for peer self-healing (risking masking disk corruption).
   */
  selfHealCorruptPayloads?: boolean;
}

export interface NodeWillowSpaceStoreHandle {
  store: WillowSpaceStore;
  kvDriver: SqliteKvDriver;
  payloadDriver: DiskPayloadDriver;
}

/**
 * Instantiates a Node 22 persistent WillowSpaceStore backed by node:sqlite
 * (`SqliteKvDriver`) and content-addressed disk payloads (`DiskPayloadDriver`).
 */
export function createNodeWillowSpaceStore(
  options: CreateNodeWillowSpaceStoreOptions,
): NodeWillowSpaceStoreHandle {
  initWillowKvSchema(options.db);
  const schemes = createMolecularWillowSchemes({
    isAuthorizedWriter: options.isAuthorizedWriter,
  });

  const kvDriver = new SqliteKvDriver(options.db, options.spaceDid);
  const payloadDriver = new DiskPayloadDriver(
    options.payloadsRootDir,
    options.spaceDid,
    schemes.payload,
    { selfHealCorruptPayloads: options.selfHealCorruptPayloads },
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

  const store = new WillowSpaceStore({
    spaceDid: options.spaceDid,
    defaultSigner: options.defaultSigner,
    entryDriver,
    payloadDriver,
    isAuthorizedWriter: options.isAuthorizedWriter,
    enforceControlLogAuthorization: options.enforceControlLogAuthorization ?? true,
    maxClockSkewMs: options.maxClockSkewMs,
    nowMs: options.nowMs,
  });

  return { store, kvDriver, payloadDriver };
}
