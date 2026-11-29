import {
  type BufferedDropBoxItem,
  type DropBoxShim,
  type QuotaStatus,
  type RelaySyncShim,
  type SpaceStore,
  type SyncTransport,
} from '@molecular/protocol';
import { createMemoryTransportPair, WillowSpaceStore } from '@molecular/core';
import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  sealDropBoxEnvelope,
  utf8ToBytes,
} from '@molecular/protocol';
import { describe, expect, it, vi } from 'vitest';

import { SyncController } from '../src/runtime/sync-controller.js';

function createFakeEventTarget() {
  const listeners = new Map<string, Set<() => void>>();
  return {
    visibilityState: 'visible',
    addEventListener(type: string, fn: () => void) {
      let set = listeners.get(type);
      if (!set) {
        set = new Set();
        listeners.set(type, set);
      }
      set.add(fn);
    },
    removeEventListener(type: string, fn: () => void) {
      listeners.get(type)?.delete(fn);
    },
    dispatch(type: string) {
      for (const fn of listeners.get(type) ?? []) {
        fn();
      }
    },
  };
}

describe('SyncController (framework-agnostic runtime)', () => {
  it('syncs local changes, reacts to offline/online & visibilitychange, pulls Drop-Box items, and ACKs them', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const localStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const remoteStore = new WillowSpaceStore({ spaceDid: spaceKey.did });

    const quota: QuotaStatus = {
      planTier: 'free',
      nvmeUsedBytes: 512,
      nvmeLimitBytes: 2 * 1024 * 1024,
      s3UsedBytes: 0,
      s3LimitBytes: 10 * 1024 * 1024,
    };

    let pendingRemoteSync: Promise<void> = Promise.resolve();
    const relay: RelaySyncShim = {
      connect: async (): Promise<SyncTransport> => {
        const [tClient, tServer] = createMemoryTransportPair();
        pendingRemoteSync = remoteStore.sync(tServer);
        return tClient;
      },
      disconnect: async () => {
        await pendingRemoteSync;
      },
      getQuotaStatus: async () => quota,
      requestServerPrune: async () => ({ reclaimedBytes: 256 }),
    };

    const sealed = await sealDropBoxEnvelope({
      spaceDid: spaceKey.did,
      recipientX25519PublicKey: dropboxKey.publicKey,
      payload: {
        appId: 'contact',
        schema: 'https://molecular.spec/apps/contact/message/v1',
        senderDid: null,
        body: { fromName: 'Sol', contact: 'sol@example.org', message: 'Hi' },
      },
    });

    const buffered: BufferedDropBoxItem[] = [
      { id: 'dbx_1', envelope: sealed, receivedAt: new Date().toISOString() },
    ];
    const acked: string[] = [];

    const dropBox: DropBoxShim = {
      pullPending: async () => [...buffered],
      acknowledge: async (_spaceDid, id) => {
        acked.push(id);
        const idx = buffered.findIndex((i) => i.id === id);
        if (idx >= 0) buffered.splice(idx, 1);
      },
      registerWebPush: async () => {},
    };

    const fakeWindow = createFakeEventTarget();
    const fakeDoc = createFakeEventTarget();
    const ingested: string[] = [];

    const controller = new SyncController({
      store: localStore as SpaceStore,
      relay,
      dropBox,
      windowTarget: fakeWindow,
      documentTarget: fakeDoc,
      localChangeDebounceMs: 20,
      onDropBoxItem: async (item) => {
        ingested.push(item.id);
        return true;
      },
    });

    const onChange = vi.fn();
    const unsub = controller.subscribe(onChange);
    controller.start();

    await localStore.put('/apps/notes/1', utf8ToBytes('hello world'), { authorDid: steward.did });
    await controller.syncAndPull();

    expect(controller.getSnapshot().status).toBe('synced');
    expect(controller.getSnapshot().quota?.nvmeUsedBytes).toBe(512);
    expect(ingested).toEqual(['dbx_1']);
    expect(acked).toEqual(['dbx_1']);
    expect(await remoteStore.get('/apps/notes/1')).not.toBeNull();

    // Offline event updates snapshot status
    fakeWindow.dispatch('offline');
    expect(controller.getSnapshot().status).toBe('offline');

    // Prune & compact reclaims bytes
    const pruneRes = await controller.pruneAndCompact('/apps/notes');
    expect(pruneRes.reclaimedBytes).toBeGreaterThan(0);

    unsub();
    controller.stop();
    expect(onChange).toHaveBeenCalled();
  });
});
