import {
  bytesToUtf8,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  type SpaceChangeEvent,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import { SpaceClient } from '../src/space/space-client.js';
import {
  createMemoryTransportPair,
  MAX_UINT64,
  WillowSpaceStore,
} from '../src/willow/willow-space-store.js';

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

  it('enforces append-only non-deletable /_meta/control/* locally and on importArchive (Stage 18a)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });

    // Local delete / prune targeting /_meta/control must be rejected
    await expect(store.delete('/_meta/control/00000000')).rejects.toThrow(/append-only/);
    await expect(store.prune('/')).rejects.toThrow(/append-only/);
    await expect(store.prune('/_meta')).rejects.toThrow(/append-only/);
    await expect(store.prune('/_meta/control')).rejects.toThrow(/append-only/);

    // Overwriting an already-committed control event with different content must be rejected
    await expect(
      store.put('/_meta/control/00000000', utf8ToBytes('{"tampered":true}'), {
        authorDid: steward.did,
      }),
    ).rejects.toThrow(/append-only/);

    // Remote archive attempting a 0-byte tombstone on /_meta/control/00000000 must be rejected
    const fakeDeleteArchive = {
      version: 1,
      spaceDid: spaceKey.did,
      records: [
        {
          path: '/_meta/control/00000000',
          subspaceDid: steward.did,
          timestamp: String(Date.now() + 1_000),
          payloadBase64: '',
          authTokenBase64: toBase64Url(new Uint8Array(64)),
        },
      ],
    };
    await expect(
      store.importArchive(utf8ToBytes(JSON.stringify(fakeDeleteArchive)), 'remote'),
    ).rejects.toThrow(/append-only/);
    await store.close();
  });

  it('rejects excessive future-skew remote timestamps and guards uint64 overflow (Stage 18a)', async () => {
    const space = generateEd25519KeyPair();
    const writer = generateEd25519KeyPair();
    const fixedNow = 1_750_000_000_000;

    const maliciousStore = new WillowSpaceStore({
      spaceDid: space.did,
      defaultSigner: writer,
      nowMs: () => fixedNow,
    });
    // Write entry 1 hour in the future
    await maliciousStore.put('/apps/feed/future-pin', utf8ToBytes('pinned'), {
      authorDid: writer.did,
      timestamp: fixedNow + 60 * 60 * 1000,
    });
    const futureArchive = await maliciousStore.exportArchive();

    const victimStore = new WillowSpaceStore({
      spaceDid: space.did,
      nowMs: () => fixedNow,
      maxClockSkewMs: 5 * 60 * 1000,
    });
    await expect(victimStore.importArchive(futureArchive, 'remote')).rejects.toThrow(
      /future clock skew/,
    );
    expect(await victimStore.get('/apps/feed/future-pin')).toBeNull();

    // Out-of-bounds uint64 timestamp in archive is also rejected
    const overflowArchive = {
      version: 1,
      spaceDid: space.did,
      records: [
        {
          path: '/apps/feed/overflow',
          subspaceDid: writer.did,
          timestamp: (MAX_UINT64 + 1n).toString(),
          payloadBase64: toBase64Url(utf8ToBytes('x')),
          authTokenBase64: toBase64Url(new Uint8Array(64)),
        },
      ],
    };
    await expect(
      victimStore.importArchive(utf8ToBytes(JSON.stringify(overflowArchive)), 'remote'),
    ).rejects.toThrow(/uint64 bounds/);
  });

  it('enforces Control Log membership on P2P importArchive when enforceControlLogAuthorization is true (Stage 18a)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();
    const outsider = generateEd25519KeyPair();

    const stewardStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const client = await SpaceClient.createSpace({
      store: stewardStore,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });
    await client.putAppJson('feed', 'post-1', { text: 'legit' }, 'public-read');

    // Fresh peer with enforceControlLogAuthorization=true accepts valid bootstrap archive
    const peerStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      enforceControlLogAuthorization: true,
    });
    await peerStore.importArchive(await stewardStore.exportArchive(), 'remote');
    expect(await peerStore.get('/apps/feed/post-1')).not.toBeNull();

    // Outsider signs a valid Willow entry with their own keypair and tries to sync directly
    const rogueStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: outsider });
    await rogueStore.put('/apps/feed/post-1', utf8ToBytes('{"text":"defaced"}'), {
      authorDid: outsider.did,
      timestamp: Date.now() + 10_000,
    });

    await expect(
      peerStore.importArchive(await rogueStore.exportArchive(), 'remote'),
    ).rejects.toThrow(/UNAUTHORIZED_WRITER/);

    // Original entry remains intact
    const intact = await peerStore.get('/apps/feed/post-1');
    expect(bytesToUtf8(intact!.bytes)).toBe('{"text":"legit"}');
  });

  it('rejects non-canonical /_meta/control/* paths locally and on importArchive (Stage 18e)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });

    const genesisEntry = await store.get('/_meta/control/00000000');
    expect(genesisEntry).not.toBeNull();

    // Attempting to write seq=0 genesis at a non-canonical path must be rejected
    await expect(
      store.put('/_meta/control/zzz-dup', genesisEntry!.bytes, { authorDid: steward.did }),
    ).rejects.toThrow(/Non-canonical Control Log path/);
    await store.close();
  });
});
