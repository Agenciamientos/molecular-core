import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { generateEd25519KeyPair, utf8ToBytes, bytesToUtf8 } from '@molecular/protocol';
import { afterEach, describe, expect, it } from 'vitest';

import { createNodeWillowSpaceStore } from '../src/node.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-core-node-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('@molecular/core/node createNodeWillowSpaceStore', () => {
  it('persists Willow entries and payloads across database reopen', async () => {
    const dir = await makeTempDir();
    const dbPath = path.join(dir, 'willow.db');
    const payloadsDir = path.join(dir, 'payloads');
    const spaceKey = generateEd25519KeyPair();
    const writer = generateEd25519KeyPair();

    // First session: write entry and close
    const db1 = new DatabaseSync(dbPath);
    const handle1 = createNodeWillowSpaceStore({
      spaceDid: spaceKey.did,
      db: db1,
      payloadsRootDir: payloadsDir,
      defaultSigner: writer,
    });
    await handle1.store.put('/apps/test/hello', utf8ToBytes('persistent-node-value'), {
      authorDid: writer.did,
    });
    expect(await handle1.payloadDriver.computeDiskBytes()).toBeGreaterThan(0);
    await handle1.store.close();
    db1.close();

    // Second session: reopen and verify persistence
    const db2 = new DatabaseSync(dbPath);
    const handle2 = createNodeWillowSpaceStore({
      spaceDid: spaceKey.did,
      db: db2,
      payloadsRootDir: payloadsDir,
      defaultSigner: writer,
    });
    const entry = await handle2.store.get('/apps/test/hello');
    expect(entry).not.toBeNull();
    expect(bytesToUtf8(entry!.bytes)).toBe('persistent-node-value');
    await handle2.store.close();
    db2.close();
  });
});
