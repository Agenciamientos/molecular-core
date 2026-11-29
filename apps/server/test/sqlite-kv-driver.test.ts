import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { EntryDriverKvStore } from '@earthstar/willow';
import { createMolecularWillowSchemes, WillowSpaceStore } from '@molecular/core';
import {
  bytesToUtf8,
  generateEd25519KeyPair,
  utf8ToBytes,
} from '@molecular/protocol';
import { afterEach, describe, expect, it } from 'vitest';

import { openSqliteDatabase } from '../src/db/sqlite.js';
import {
  DiskPayloadDriver,
  sweepUnreferencedPayloadsFromArchive,
} from '../src/storage/disk-payload-driver.js';
import {
  decodeKvKey,
  encodeKvKey,
  initWillowKvSchema,
  SqliteKvDriver,
} from '../src/storage/sqlite-kv-driver.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-srv-kv-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('SqliteKvDriver & DiskPayloadDriver (Willow Node 22 persistence)', () => {
  it('preserves exact Willow KvKey ordering across Uint8Array, string, number, and boolean parts', async () => {
    const db = openSqliteDatabase(':memory:');
    initWillowKvSchema(db);
    const kv = new SqliteKvDriver(db, 'did:key:space-test');

    const keys = [
      [new Uint8Array([0x00, 0x01])],
      [new Uint8Array([0x00, 0x02])],
      [new Uint8Array([0x01])],
      ['a'],
      ['a', 'b'],
      ['b'],
      [-100.5],
      [-1],
      [0],
      [42],
      [false],
      [true],
    ];

    // Insert in reverse order to ensure SQLite sorts them strictly by encoded key
    for (let i = keys.length - 1; i >= 0; i--) {
      const k = keys[i]!;
      expect(decodeKvKey(encodeKvKey(k))).toEqual(k);
      await kv.set(k, { idx: i, bytes: new Uint8Array([i]), big: BigInt(i) });
    }

    const listed: number[] = [];
    for await (const item of kv.list<{ idx: number }>({})) {
      listed.push(item.value.idx);
    }
    expect(listed).toEqual(keys.map((_, idx) => idx));

    // Prefix query only matches exact prefix and children
    const prefixItems: number[] = [];
    for await (const item of kv.list<{ idx: number }>({ prefix: ['a'] })) {
      prefixItems.push(item.value.idx);
    }
    expect(prefixItems).toEqual([3, 4]);

    db.close();
  });

  it('persists WillowSpaceStore across restarts and physically unlinks payloads on prefix prune()', async () => {
    const dir = await makeTempDir();
    const dbPath = path.join(dir, 'willow.sqlite');
    const payloadsDir = path.join(dir, 'payloads');

    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const schemes = createMolecularWillowSchemes();

    // Session 1: write entries to persistent store
    const db1 = openSqliteDatabase(dbPath);
    initWillowKvSchema(db1);
    const kv1 = new SqliteKvDriver(db1, spaceKey.did);
    const payloadDriver1 = new DiskPayloadDriver(payloadsDir, spaceKey.did, schemes.payload);
    const store1 = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: steward,
      entryDriver: new EntryDriverKvStore({
        kvDriver: kv1,
        namespaceScheme: schemes.namespace,
        subspaceScheme: schemes.subspace,
        pathScheme: schemes.path,
        payloadScheme: schemes.payload,
        fingerprintScheme: schemes.fingerprint,
        getPayloadLength: (digest) => payloadDriver1.length(digest),
      }),
      payloadDriver: payloadDriver1,
    });

    await store1.put('/apps/notes/a', utf8ToBytes('A'.repeat(2048)), { authorDid: steward.did });
    await store1.put('/apps/notes/b', utf8ToBytes('B'.repeat(2048)), { authorDid: steward.did });
    const bytesBefore = await payloadDriver1.computeDiskBytes();
    // 2 x 2048-byte payloads + 2 x 64-byte Ed25519 Willow auth tokens
    expect(bytesBefore).toBe(4096 + 128);

    await store1.close();
    db1.close();

    // Session 2: reopen from SQLite + disk payloads, verify persistence, then prune()
    const db2 = openSqliteDatabase(dbPath);
    initWillowKvSchema(db2);
    const kv2 = new SqliteKvDriver(db2, spaceKey.did);
    const payloadDriver2 = new DiskPayloadDriver(payloadsDir, spaceKey.did, schemes.payload);
    const store2 = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: steward,
      entryDriver: new EntryDriverKvStore({
        kvDriver: kv2,
        namespaceScheme: schemes.namespace,
        subspaceScheme: schemes.subspace,
        pathScheme: schemes.path,
        payloadScheme: schemes.payload,
        fingerprintScheme: schemes.fingerprint,
        getPayloadLength: (digest) => payloadDriver2.length(digest),
      }),
      payloadDriver: payloadDriver2,
    });

    const loaded = await store2.get('/apps/notes/a');
    expect(loaded).not.toBeNull();
    expect(bytesToUtf8(loaded!.bytes)).toBe('A'.repeat(2048));

    const pruned = await store2.prune('/apps/notes');
    expect(pruned.reclaimedBytes).toBe(4096);
    expect(await store2.list({ prefix: '/apps/notes' })).toEqual([]);
    const swept = await sweepUnreferencedPayloadsFromArchive(
      await store2.exportArchive(),
      payloadDriver2,
    );
    expect(swept).toBe(4096);
    // Only the 64-byte Ed25519 auth token of the 0-byte prune tombstone remains on disk
    const bytesAfter = await payloadDriver2.computeDiskBytes();
    expect(bytesAfter).toBeLessThanOrEqual(128);
    expect(bytesBefore - bytesAfter).toBeGreaterThanOrEqual(4096);

    await store2.close();
    db2.close();
  });
});
