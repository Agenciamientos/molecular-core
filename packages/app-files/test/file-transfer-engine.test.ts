import type { EphemeralChannel } from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  computeSha256Hex,
  type FileRecord,
  type FileTransferProgress,
  MemoryFileStorage,
  type P2pFileTransport,
  SpaceFileTransferEngine,
} from '../src/index.js';

class MockEphemeralHub {
  private readonly channels = new Map<
    string,
    Map<string, Set<(bytes: Uint8Array) => void>>
  >();

  public createChannel(peerId: string): EphemeralChannel {
    const topicMap = new Map<string, Set<(bytes: Uint8Array) => void>>();
    this.channels.set(peerId, topicMap);

    return {
      publish: async (topic: string, bytes: Uint8Array): Promise<void> => {
        for (const [otherId, otherTopics] of this.channels.entries()) {
          if (otherId === peerId) continue;
          const listeners = otherTopics.get(topic);
          if (listeners) {
            for (const fn of [...listeners]) {
              queueMicrotask(() => fn(bytes.slice()));
            }
          }
        }
      },
      subscribe: (topic: string, listener: (bytes: Uint8Array) => void): (() => void) => {
        let set = topicMap.get(topic);
        if (!set) {
          set = new Set();
          topicMap.set(topic, set);
        }
        set.add(listener);
        return () => {
          set?.delete(listener);
        };
      },
      close: (): void => {
        this.channels.delete(peerId);
      },
    };
  }
}

class MockP2pMesh {
  private readonly peers = new Map<
    string,
    {
      directListeners: Map<string, Set<(bytes: Uint8Array, peerId: string) => void>>;
      statusListeners: Set<(status: { state: string; connectedPeerCount: number }) => void>;
    }
  >();

  public createTransport(peerId: string): P2pFileTransport {
    const entry = {
      directListeners: new Map<string, Set<(bytes: Uint8Array, peerId: string) => void>>(),
      statusListeners: new Set<(status: { state: string; connectedPeerCount: number }) => void>(),
    };
    this.peers.set(peerId, entry);
    this.notifyAll();

    return {
      peerId,
      getConnectedPeerIds: () => [...this.peers.keys()].filter((id) => id !== peerId),
      sendToPeer: (remotePeerId: string, topic: string, bytes: Uint8Array): boolean => {
        const target = this.peers.get(remotePeerId);
        if (!target) return false;
        const listeners = target.directListeners.get(topic);
        if (listeners) {
          for (const fn of [...listeners]) {
            queueMicrotask(() => fn(bytes.slice(), peerId));
          }
        }
        return true;
      },
      onDirectMessage: (
        topic: string,
        listener: (bytes: Uint8Array, peerId: string) => void,
      ): (() => void) => {
        let set = entry.directListeners.get(topic);
        if (!set) {
          set = new Set();
          entry.directListeners.set(topic, set);
        }
        set.add(listener);
        return () => {
          set?.delete(listener);
        };
      },
      onStatusChange: (
        listener: (status: { state: string; connectedPeerCount: number }) => void,
      ): (() => void) => {
        entry.statusListeners.add(listener);
        return () => {
          entry.statusListeners.delete(listener);
        };
      },
    };
  }

  public disconnect(peerId: string): void {
    this.peers.delete(peerId);
    this.notifyAll();
  }

  private notifyAll(): void {
    for (const [id, entry] of this.peers.entries()) {
      const count = this.peers.size - 1;
      for (const fn of [...entry.statusListeners]) {
        queueMicrotask(() =>
          fn({ state: count > 0 ? 'connected' : 'idle', connectedPeerCount: count }),
        );
      }
      void id;
    }
  }
}

async function flushTicks(n = 12): Promise<void> {
  for (let i = 0; i < n; i += 1) {
    await new Promise((r) => setTimeout(r, 2));
  }
}

function makeFileRecord(sha256: string, sizeBytes: number, chunkSize = 16_384): FileRecord {
  return {
    id: '000000000000001-abcd1234',
    name: 'lecture-01.bin',
    mimeType: 'application/octet-stream',
    sizeBytes,
    sha256,
    chunkSize,
    chunkCount: sizeBytes === 0 ? 0 : Math.ceil(sizeBytes / chunkSize),
    authorDid: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
    createdAt: new Date().toISOString(),
  };
}

describe('SpaceFileTransferEngine (P2P Disk swarming & integrity)', () => {
  it('transfers a multi-chunk file from Peer A to Peer B, then swarms from Peer B to Peer C after Peer A leaves', async () => {
    const spaceDid = 'did:key:z6MkSpaceFiles1';
    const hub = new MockEphemeralHub();
    const mesh = new MockP2pMesh();

    // 100 KB binary payload across 7 chunks (16 KB each)
    const data = new Uint8Array(100_000);
    for (let i = 0; i < data.length; i += 1) {
      data[i] = (i * 29 + 7) & 0xff;
    }
    const sha256 = await computeSha256Hex(data);
    const record = makeFileRecord(sha256, data.byteLength, 16_384);

    const storageA = new MemoryFileStorage();
    await storageA.putFile(spaceDid, sha256, data);

    const storageB = new MemoryFileStorage();
    const engineA = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageA,
      ephemeral: hub.createChannel('peer-a'),
      transport: mesh.createTransport('peer-a'),
    });
    const engineB = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageB,
      ephemeral: hub.createChannel('peer-b'),
      transport: mesh.createTransport('peer-b'),
    });

    await engineA.start();
    await engineB.start();
    await flushTicks();

    expect(engineB.getSeedersForHash(sha256)).toEqual(['peer-a']);

    const progressUpdates: FileTransferProgress[] = [];
    await engineB.fetchFile(record, (p) => progressUpdates.push({ ...p }));

    expect(progressUpdates.at(-1)?.status).toBe('completed');
    expect(await storageB.hasFile(spaceDid, sha256)).toBe(true);
    const blobB = await storageB.getFileBlob(spaceDid, sha256);
    expect(new Uint8Array(await blobB!.arrayBuffer())).toEqual(data);

    // Peer A goes offline; Peer C joins and downloads from Peer B (swarming!)
    engineA.close();
    mesh.disconnect('peer-a');

    const storageC = new MemoryFileStorage();
    const engineC = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageC,
      ephemeral: hub.createChannel('peer-c'),
      transport: mesh.createTransport('peer-c'),
    });
    await engineC.start();
    await flushTicks();

    expect(engineC.getSeedersForHash(sha256)).toEqual(['peer-b']);
    await engineC.fetchFile(record);
    expect(await storageC.hasFile(spaceDid, sha256)).toBe(true);
    expect(await storageC.getUsageBytes(spaceDid)).toBe(data.byteLength);

    engineB.close();
    engineC.close();
  });

  it('rejects a file whose received bytes fail SHA-256 verification and cleans up local storage', async () => {
    const spaceDid = 'did:key:z6MkSpaceFilesCorrupt';
    const hub = new MockEphemeralHub();
    const mesh = new MockP2pMesh();

    const honestData = new Uint8Array(8192).fill(42);
    const expectedSha = await computeSha256Hex(honestData);
    const corruptData = new Uint8Array(8192).fill(99);

    const storageA = new MemoryFileStorage();
    // Seed corrupt bytes under the honest hash
    await storageA.putFile(spaceDid, expectedSha, corruptData);

    const storageB = new MemoryFileStorage();
    const engineA = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageA,
      ephemeral: hub.createChannel('peer-a'),
      transport: mesh.createTransport('peer-a'),
    });
    const engineB = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageB,
      ephemeral: hub.createChannel('peer-b'),
      transport: mesh.createTransport('peer-b'),
    });

    await engineA.start();
    await engineB.start();
    await flushTicks();

    const record = makeFileRecord(expectedSha, honestData.byteLength, 4096);
    await expect(engineB.fetchFile(record)).rejects.toThrow(/SHA-256 mismatch/i);
    expect(await storageB.hasFile(spaceDid, expectedSha)).toBe(false);

    engineA.close();
    engineB.close();
  });

  it('handles 0-byte files cleanly without requiring an online seeder', async () => {
    const spaceDid = 'did:key:z6MkSpaceEmptyFile';
    const hub = new MockEphemeralHub();
    const mesh = new MockP2pMesh();
    const emptySha = await computeSha256Hex(new Uint8Array(0));
    const record = makeFileRecord(emptySha, 0);

    const storage = new MemoryFileStorage();
    const engine = new SpaceFileTransferEngine({
      spaceDid,
      storage,
      ephemeral: hub.createChannel('solo'),
      transport: mesh.createTransport('solo'),
    });
    await engine.start();

    await engine.fetchFile(record);
    expect(await storage.hasFile(spaceDid, emptySha)).toBe(true);
    expect(await storage.getUsageBytes(spaceDid)).toBe(0);

    engine.close();
  });

  it('uses storage.computeSha256() when available instead of buffering via getFileBlob()', async () => {
    const spaceDid = 'did:key:z6MkSpaceStreamHash';
    const hub = new MockEphemeralHub();
    const mesh = new MockP2pMesh();

    const data = new Uint8Array(12_000).map((_, i) => (i * 7) & 0xff);
    const sha256 = await computeSha256Hex(data);
    const record = makeFileRecord(sha256, data.byteLength, 4096);

    const storageA = new MemoryFileStorage();
    await storageA.putFile(spaceDid, sha256, data);

    const baseStorageB = new MemoryFileStorage();
    let computeSha256Called = false;
    let getFileBlobCalled = false;
    const streamingStorageB: typeof baseStorageB & {
      computeSha256: (s: string, h: string) => Promise<string | null>;
    } = Object.assign(baseStorageB, {
      getFileBlob: async (...args: Parameters<typeof baseStorageB.getFileBlob>) => {
        getFileBlobCalled = true;
        return MemoryFileStorage.prototype.getFileBlob.apply(baseStorageB, args);
      },
      computeSha256: async (s: string, h: string) => {
        computeSha256Called = true;
        const blob = await MemoryFileStorage.prototype.getFileBlob.call(baseStorageB, s, h);
        return blob ? computeSha256Hex(blob) : null;
      },
    });

    const engineA = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageA,
      ephemeral: hub.createChannel('peer-a'),
      transport: mesh.createTransport('peer-a'),
    });
    const engineB = new SpaceFileTransferEngine({
      spaceDid,
      storage: streamingStorageB,
      ephemeral: hub.createChannel('peer-b'),
      transport: mesh.createTransport('peer-b'),
    });

    await engineA.start();
    await engineB.start();
    await flushTicks();

    await engineB.fetchFile(record);
    expect(computeSha256Called).toBe(true);
    expect(getFileBlobCalled).toBe(false);
    expect(await streamingStorageB.hasFile(spaceDid, sha256)).toBe(true);

    engineA.close();
    engineB.close();
  });

  it('chunks large local inventories (>1000 hashes) across multiple presence frames', async () => {
    const spaceDid = 'did:key:z6MkSpaceLargeInventory';
    const hub = new MockEphemeralHub();
    const mesh = new MockP2pMesh();

    const totalHashes = 1_050;
    const fakeHashes = Array.from({ length: totalHashes }, (_, i) =>
      i.toString(16).padStart(64, '0'),
    );

    const baseStorageA = new MemoryFileStorage();
    baseStorageA.listFiles = async () =>
      fakeHashes.map((sha256) => ({ sha256, sizeBytes: 1 }));

    const storageB = new MemoryFileStorage();
    const engineA = new SpaceFileTransferEngine({
      spaceDid,
      storage: baseStorageA,
      ephemeral: hub.createChannel('peer-a'),
      transport: mesh.createTransport('peer-a'),
    });
    const engineB = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageB,
      ephemeral: hub.createChannel('peer-b'),
      transport: mesh.createTransport('peer-b'),
    });

    await engineA.start();
    await engineB.start();
    await flushTicks();

    expect(engineB.getSeedersForHash(fakeHashes[0]!)).toEqual(['peer-a']);
    expect(engineB.getSeedersForHash(fakeHashes[1_049]!)).toEqual(['peer-a']);

    engineA.close();
    engineB.close();
  });

  it('streamFile() streams ordered chunks directly to sink without writing to local storage', async () => {
    const spaceDid = 'did:key:z6MkSpaceDirectStream';
    const hub = new MockEphemeralHub();
    const mesh = new MockP2pMesh();

    const data = new Uint8Array(25_000).map((_, i) => (i * 13 + 5) & 0xff);
    const expectedSha = await computeSha256Hex(data);
    const record = makeFileRecord(expectedSha, data.byteLength, 4096);

    const storageA = new MemoryFileStorage();
    await storageA.putFile(spaceDid, expectedSha, data);
    const storageB = new MemoryFileStorage();

    const engineA = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageA,
      ephemeral: hub.createChannel('peer-a'),
      transport: mesh.createTransport('peer-a'),
    });
    const engineB = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageB,
      ephemeral: hub.createChannel('peer-b'),
      transport: mesh.createTransport('peer-b'),
    });

    await engineA.start();
    await engineB.start();
    await flushTicks();

    const receivedChunks: Uint8Array[] = [];
    let closed = false;
    let aborted = false;
    const statuses: string[] = [];

    await engineB.streamFile(
      record,
      {
        writeChunk: async (bytes) => {
          receivedChunks.push(new Uint8Array(bytes));
        },
        close: async () => {
          closed = true;
        },
        abort: async () => {
          aborted = true;
        },
      },
      (p) => statuses.push(p.status),
    );

    expect(closed).toBe(true);
    expect(aborted).toBe(false);
    expect(statuses[statuses.length - 1]).toBe('completed');
    // Must NOT store anything in Browser P2P Disk
    expect(await storageB.hasFile(spaceDid, expectedSha)).toBe(false);
    expect(await storageB.getUsageBytes(spaceDid)).toBe(0);

    // Reassembled bytes match byte-for-byte
    const totalLen = receivedChunks.reduce((acc, c) => acc + c.byteLength, 0);
    const out = new Uint8Array(totalLen);
    let offset = 0;
    for (const c of receivedChunks) {
      out.set(c, offset);
      offset += c.byteLength;
    }
    expect(out).toEqual(data);

    engineA.close();
    engineB.close();
  });

  it('streamFile() aborts sink before writing the final chunk on SHA-256 mismatch', async () => {
    const spaceDid = 'did:key:z6MkSpaceDirectStreamCorrupt';
    const hub = new MockEphemeralHub();
    const mesh = new MockP2pMesh();

    const honestData = new Uint8Array(10_000).fill(7);
    const expectedSha = await computeSha256Hex(honestData);
    const corruptData = new Uint8Array(10_000).fill(8);
    const record = makeFileRecord(expectedSha, honestData.byteLength, 4096); // 3 chunks

    const storageA = new MemoryFileStorage();
    await storageA.putFile(spaceDid, expectedSha, corruptData);
    const storageB = new MemoryFileStorage();

    const engineA = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageA,
      ephemeral: hub.createChannel('peer-a'),
      transport: mesh.createTransport('peer-a'),
    });
    const engineB = new SpaceFileTransferEngine({
      spaceDid,
      storage: storageB,
      ephemeral: hub.createChannel('peer-b'),
      transport: mesh.createTransport('peer-b'),
    });

    await engineA.start();
    await engineB.start();
    await flushTicks();

    let chunksWritten = 0;
    let closed = false;
    let aborted = false;

    await expect(
      engineB.streamFile(record, {
        writeChunk: async () => {
          chunksWritten += 1;
        },
        close: async () => {
          closed = true;
        },
        abort: async () => {
          aborted = true;
        },
      }),
    ).rejects.toThrow(/SHA-256 mismatch/i);

    // Only the first 2 of 3 chunks should have been written; final chunk withheld on mismatch
    expect(chunksWritten).toBe(2);
    expect(closed).toBe(false);
    expect(aborted).toBe(true);

    engineA.close();
    engineB.close();
  });
});
