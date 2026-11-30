import {
  bytesToUtf8,
  generateEd25519KeyPair,
  type SpaceChangeEvent,
  utf8ToBytes,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import { createMemoryTransportPair, WillowSpaceStore } from '../src/willow/willow-space-store.js';

describe('WillowSpaceStore (ADR-003)', () => {
  it('supports put, get, list, delete, and reactive subscriptions', async () => {
    const space = generateEd25519KeyPair();
    const writer = generateEd25519KeyPair();
    const store = new WillowSpaceStore({ spaceDid: space.did, defaultSigner: writer });

    const events: SpaceChangeEvent[] = [];
    const unsubscribe = store.subscribe('/apps/appointments', (ev) => events.push(ev));

    await store.put('/apps/appointments/2026-12-01', utf8ToBytes('first'), {
      authorDid: writer.did,
    });
    await store.put('/apps/appointments/2026-12-02', utf8ToBytes('second'), {
      authorDid: writer.did,
    });
    await store.put('/apps/other/ignored', utf8ToBytes('other'), {
      authorDid: writer.did,
    });

    const fetched = await store.get('/apps/appointments/2026-12-01');
    expect(fetched).not.toBeNull();
    expect(bytesToUtf8(fetched!.bytes)).toBe('first');
    expect(fetched!.authorDid).toBe(writer.did);

    const listed = await store.list({ prefix: '/apps/appointments' });
    expect(listed.map((e) => e.path)).toEqual([
      '/apps/appointments/2026-12-01',
      '/apps/appointments/2026-12-02',
    ]);

    const reversed = await store.list({ prefix: '/apps/appointments', reverse: true, limit: 1 });
    expect(reversed.map((e) => e.path)).toEqual(['/apps/appointments/2026-12-02']);

    await store.delete('/apps/appointments/2026-12-01');
    expect(await store.get('/apps/appointments/2026-12-01')).toBeNull();
    expect((await store.list({ prefix: '/apps/appointments' })).map((e) => e.path)).toEqual([
      '/apps/appointments/2026-12-02',
    ]);

    expect(events.map((e) => e.type)).toEqual(['put', 'put', 'delete']);
    unsubscribe();
    await store.close();
  });

  it('syncs signed entries across two peers and propagates physical prefix pruning', async () => {
    const space = generateEd25519KeyPair();
    const writer = generateEd25519KeyPair();

    const clientStore = new WillowSpaceStore({ spaceDid: space.did, defaultSigner: writer });
    const blindSeederStore = new WillowSpaceStore({ spaceDid: space.did }); // No signing key

    await clientStore.put('/apps/appointments/01', utf8ToBytes('a'.repeat(500)), {
      authorDid: writer.did,
    });
    await clientStore.put('/apps/appointments/02', utf8ToBytes('b'.repeat(500)), {
      authorDid: writer.did,
    });

    const [t1, t2] = createMemoryTransportPair();
    await Promise.all([clientStore.sync(t1), blindSeederStore.sync(t2)]);

    const seederBefore = await blindSeederStore.getStorageMetrics();
    expect(seederBefore.logicalBytes).toBe(1000);
    expect((await blindSeederStore.list({ prefix: '/apps/appointments' })).length).toBe(2);

    // Client prunes /apps/appointments -> reclaims 1000 bytes locally
    const pruneResult = await clientStore.prune('/apps/appointments');
    expect(pruneResult.reclaimedBytes).toBe(1000);
    expect((await clientStore.getStorageMetrics()).logicalBytes).toBe(0);

    // Re-sync propagates the prefix prune to the blind seeder -> reclaims 1000 bytes on server too
    const [t3, t4] = createMemoryTransportPair();
    await Promise.all([clientStore.sync(t3), blindSeederStore.sync(t4)]);

    const seederAfter = await blindSeederStore.getStorageMetrics();
    expect(seederAfter.logicalBytes).toBe(0);
    expect(await blindSeederStore.list({ prefix: '/apps/appointments' })).toEqual([]);
  });

  it('rejects tampered Ed25519 signatures on importArchive', async () => {
    const space = generateEd25519KeyPair();
    const writer = generateEd25519KeyPair();

    const storeA = new WillowSpaceStore({ spaceDid: space.did, defaultSigner: writer });
    await storeA.put('/apps/storefront/site.json', utf8ToBytes('{"ok":true}'), {
      authorDid: writer.did,
    });

    const archiveJson = JSON.parse(bytesToUtf8(await storeA.exportArchive())) as {
      version: 1;
      spaceDid: string;
      records: Array<{ payloadBase64: string }>;
    };
    // Tamper payload bytes without re-signing
    archiveJson.records[0]!.payloadBase64 = Buffer.from('{"ok":false}').toString('base64url');

    const storeB = new WillowSpaceStore({ spaceDid: space.did });
    await expect(storeB.importArchive(utf8ToBytes(JSON.stringify(archiveJson)))).rejects.toThrow(
      /Rejected archive entry/,
    );
  });

  it('rejects sync() promptly on transport error or timeout instead of hanging', async () => {
    const space = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const store = new WillowSpaceStore({ spaceDid: space.did, defaultSigner: steward });

    let errorCb: ((err: Error) => void) | undefined;
    const errorTransport = {
      id: 'err-transport',
      kind: 'websocket' as const,
      async send() {
        queueMicrotask(() => errorCb?.(new Error('Sync error (SPACE_NOT_FOUND): inactive')));
      },
      onFrame() {
        return () => {};
      },
      onError(listener: (err: Error) => void) {
        errorCb = listener;
        return () => {
          errorCb = undefined;
        };
      },
      async close() {},
    };

    await expect(store.sync(errorTransport)).rejects.toThrow(/SPACE_NOT_FOUND/);

    const silentTransport = {
      id: 'silent-transport',
      kind: 'websocket' as const,
      async send() {},
      onFrame() {
        return () => {};
      },
      async close() {},
    };

    await expect(store.sync(silentTransport, { timeoutMs: 40 })).rejects.toThrow(/timed out/);
    await store.close();
  });
});
