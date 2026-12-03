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
  });

  return { store, kvDriver, payloadDriver };
}
