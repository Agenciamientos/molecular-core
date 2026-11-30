import { EntryDriverKvStore, PayloadDriverMemory } from '@earthstar/willow';
import { generateEd25519KeyPair, utf8ToBytes } from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  compareBytes,
  createMolecularWillowSchemes,
  WillowSpaceStore,
} from '../src/index.js';
import { IndexedDbKvDriver } from '../src/willow/indexeddb-kv-driver.js';

function asBytes(key: unknown): Uint8Array {
  if (key instanceof ArrayBuffer) {
    return new Uint8Array(key);
  }
  if (ArrayBuffer.isView(key)) {
    return new Uint8Array(key.buffer, key.byteOffset, key.byteLength);
  }
  throw new Error('Expected binary IDB key');
}

interface FakeKeyRange {
  lower?: Uint8Array;
  upper?: Uint8Array;
  lowerOpen: boolean;
  upperOpen: boolean;
}

/**
 * Strict mock IDBKeyRange that mirrors browser spec behavior:
 * throws DataError whenever lower > upper or (lower === upper && (lowerOpen || upperOpen)).
 */
const strictKeyRangeApi = {
  bound(lower: ArrayBuffer, upper: ArrayBuffer, lowerOpen = false, upperOpen = false): IDBKeyRange {
    const l = asBytes(lower);
    const u = asBytes(upper);
    const cmp = compareBytes(l, u);
    if (cmp > 0 || (cmp === 0 && (lowerOpen || upperOpen))) {
      const err = new Error(
        "Failed to execute 'bound' on 'IDBKeyRange': The lower key is greater than the upper key.",
      );
      err.name = 'DataError';
      throw err;
    }
    return { lower: l, upper: u, lowerOpen, upperOpen } as unknown as IDBKeyRange;
  },
  lowerBound(lower: ArrayBuffer, lowerOpen = false): IDBKeyRange {
    return { lower: asBytes(lower), lowerOpen, upperOpen: false } as unknown as IDBKeyRange;
  },
  upperBound(upper: ArrayBuffer, upperOpen = false): IDBKeyRange {
    return { upper: asBytes(upper), lowerOpen: false, upperOpen } as unknown as IDBKeyRange;
  },
} as unknown as typeof IDBKeyRange;

function createStrictMockIndexedDB(): {
  idb: IDBFactory;
  commitCounts: { completed: number };
} {
  const databases = new Map<string, Map<string, { key: ArrayBuffer; value: unknown }>>();
  const commitCounts = { completed: 0 };

  const hexKey = (bytes: Uint8Array) =>
    Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

  const matchesRange = (keyBytes: Uint8Array, range?: FakeKeyRange): boolean => {
    if (!range) return true;
    if (range.lower) {
      const c = compareBytes(keyBytes, range.lower);
      if (c < 0 || (c === 0 && range.lowerOpen)) return false;
    }
    if (range.upper) {
      const c = compareBytes(keyBytes, range.upper);
      if (c > 0 || (c === 0 && range.upperOpen)) return false;
    }
    return true;
  };

  const idb = {
    open(name: string) {
      const req: Record<string, unknown> = {
        result: null,
        error: null,
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
      };

      let storeMap = databases.get(name);
      const isNew = !storeMap;
      if (!storeMap) {
        storeMap = new Map();
        databases.set(name, storeMap);
      }

      const db = {
        objectStoreNames: {
          contains: () => true,
        },
        createObjectStore: () => ({}),
        close: () => {},
        transaction(_stores: string[], _mode: string) {
          const tx: Record<string, unknown> = {
            oncomplete: null,
            onerror: null,
            onabort: null,
            error: null,
            objectStore: () => ({
              get(key: ArrayBuffer) {
                const op: Record<string, unknown> = { result: undefined, onsuccess: null, onerror: null };
                queueMicrotask(() => {
                  op.result = storeMap!.get(hexKey(asBytes(key)))?.value;
                  (op.onsuccess as (() => void) | null)?.();
                });
                return op;
              },
              count(key: ArrayBuffer) {
                const op: Record<string, unknown> = { result: 0, onsuccess: null, onerror: null };
                queueMicrotask(() => {
                  op.result = storeMap!.has(hexKey(asBytes(key))) ? 1 : 0;
                  (op.onsuccess as (() => void) | null)?.();
                });
                return op;
              },
              put(value: unknown, key: ArrayBuffer) {
                const copy = asBytes(key).slice();
                storeMap!.set(hexKey(copy), { key: copy.buffer, value });
                return {};
              },
              delete(key: ArrayBuffer) {
                storeMap!.delete(hexKey(asBytes(key)));
                return {};
              },
              clear() {
                storeMap!.clear();
                return {};
              },
              openCursor(range?: IDBKeyRange, direction: IDBCursorDirection = 'next') {
                const op: Record<string, unknown> = { result: null, onsuccess: null, onerror: null };
                queueMicrotask(() => {
                  const entries = [...storeMap!.values()]
                    .filter((entry) => matchesRange(asBytes(entry.key), range as unknown as FakeKeyRange | undefined))
                    .sort((a, b) => compareBytes(asBytes(a.key), asBytes(b.key)));
                  if (direction === 'prev') {
                    entries.reverse();
                  }

                  let idx = 0;
                  const emitNext = () => {
                    if (idx >= entries.length) {
                      op.result = null;
                      (op.onsuccess as (() => void) | null)?.();
                      return;
                    }
                    const current = entries[idx]!;
                    idx += 1;
                    op.result = {
                      key: current.key,
                      value: current.value,
                      continue: () => queueMicrotask(emitNext),
                    };
                    (op.onsuccess as (() => void) | null)?.();
                  };
                  emitNext();
                });
                return op;
              },
            }),
          };

          // Complete transaction asynchronously (simulating real IndexedDB commit latency)
          setTimeout(() => {
            commitCounts.completed += 1;
            (tx.oncomplete as (() => void) | null)?.();
          }, 0);

          return tx;
        },
      };

      req.result = db;
      queueMicrotask(() => {
        if (isNew) {
          (req.onupgradeneeded as (() => void) | null)?.();
        }
        (req.onsuccess as (() => void) | null)?.();
      });

      return req;
    },
  } as unknown as IDBFactory;

  return { idb, commitCounts };
}

describe('IndexedDbKvDriver (Willow browser persistence)', () => {
  it('handles inverted/empty ranges without throwing IDBKeyRange DataError and awaits batch commits', async () => {
    const { idb, commitCounts } = createStrictMockIndexedDB();
    const driver = new IndexedDbKvDriver('test_kv_bounds', {
      indexedDB: idb,
      keyRangeApi: strictKeyRangeApi,
    });

    const batch = driver.batch();
    batch.set(['layer', 1, 'a'], 'val-a');
    batch.set(['layer', 1, 'b'], 'val-b');
    batch.set(['layer', 1, 'c'], 'val-c');
    const beforeCommit = commitCounts.completed;
    await batch.commit();
    expect(commitCounts.completed).toBeGreaterThan(beforeCommit);

    // Inverted range (start > end) MUST yield empty instead of throwing DataError
    const inverted: unknown[] = [];
    for await (const row of driver.list({
      prefix: ['layer'],
      start: ['layer', 1, 'z'],
      end: ['layer', 1, 'a'],
    })) {
      inverted.push(row);
    }
    expect(inverted).toEqual([]);

    // Equal start === end MUST yield empty
    const equalBounds: unknown[] = [];
    for await (const row of driver.list({
      start: ['layer', 1, 'b'],
      end: ['layer', 1, 'b'],
    })) {
      equalBounds.push(row);
    }
    expect(equalBounds).toEqual([]);

    // Normal range + reverse + limit work accurately
    const normal: string[] = [];
    for await (const row of driver.list<string>(
      { prefix: ['layer', 1], start: ['layer', 1, 'a'], end: ['layer', 1, 'c'] },
      { reverse: true, limit: 1 },
    )) {
      normal.push(row.value);
    }
    expect(normal).toEqual(['val-b']);
    await driver.close();
  });

  it('supports multi-layer Willow skiplist writes and reloads cleanly across 30 entries', async () => {
    const { idb } = createStrictMockIndexedDB();
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const schemes = createMolecularWillowSchemes();

    const kvDriver = new IndexedDbKvDriver('test_willow_skiplist', {
      indexedDB: idb,
      keyRangeApi: strictKeyRangeApi,
    });
    const payloadDriver = new PayloadDriverMemory(schemes.payload);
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
      spaceDid: spaceKey.did,
      defaultSigner: steward,
      entryDriver,
      payloadDriver,
    });

    for (let i = 0; i < 30; i += 1) {
      await store.put(
        `/apps/appointments/item-${String(i).padStart(3, '0')}`,
        utf8ToBytes(JSON.stringify({ idx: i })),
        { authorDid: steward.did, timestamp: 1_700_000_000_000 + i * 10 },
      );
    }

    const listed = await store.list({ prefix: '/apps/appointments' });
    expect(listed).toHaveLength(30);

    await store.prune('/apps/appointments');
    expect(await store.list({ prefix: '/apps/appointments' })).toHaveLength(0);
    await store.close();
    await kvDriver.close();
  });
});
