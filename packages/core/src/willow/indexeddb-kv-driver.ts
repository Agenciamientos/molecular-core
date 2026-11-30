import type { KvBatch, KvDriver, KvKey } from '@earthstar/willow';

import {
  decodeKvKey,
  encodeKvKey,
  type KvSelector,
  resolveKvSelectorBounds,
} from './kv-key-codec.js';

const KV_STORE_NAME = 'kv';

type BatchOp =
  | { kind: 'set'; key: KvKey; value: unknown }
  | { kind: 'delete'; key: KvKey };

function toOwnedArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer;
}

function keyToUint8Array(key: IDBValidKey): Uint8Array | null {
  if (key instanceof ArrayBuffer) {
    return new Uint8Array(key);
  }
  if (ArrayBuffer.isView(key)) {
    return new Uint8Array(key.buffer, key.byteOffset, key.byteLength).slice();
  }
  return null;
}

function toIdbKeyRange(
  selector: KvSelector,
  keyRangeApi: typeof IDBKeyRange = globalThis.IDBKeyRange,
): { empty: true } | { empty: false; range: IDBKeyRange | undefined } {
  const bounds = resolveKvSelectorBounds(selector);
  if (bounds.empty) {
    return { empty: true };
  }

  if (bounds.lower && bounds.upper) {
    return {
      empty: false,
      range: keyRangeApi.bound(
        toOwnedArrayBuffer(bounds.lower),
        toOwnedArrayBuffer(bounds.upper),
        false,
        true,
      ),
    };
  }
  if (bounds.lower) {
    return {
      empty: false,
      range: keyRangeApi.lowerBound(toOwnedArrayBuffer(bounds.lower), false),
    };
  }
  if (bounds.upper) {
    return {
      empty: false,
      range: keyRangeApi.upperBound(toOwnedArrayBuffer(bounds.upper), true),
    };
  }
  return { empty: false, range: undefined };
}

class IndexedDbKvBatch implements KvBatch {
  private readonly getDb: () => Promise<IDBDatabase>;
  private ops: BatchOp[] = [];

  constructor(getDb: () => Promise<IDBDatabase>) {
    this.getDb = getDb;
  }

  public set<Value>(key: KvKey, value: Value): void {
    this.ops.push({ kind: 'set', key, value });
  }

  public delete(key: KvKey): void {
    this.ops.push({ kind: 'delete', key });
  }

  public async commit(): Promise<void> {
    if (this.ops.length === 0) {
      return;
    }
    const queued = this.ops;
    this.ops = [];

    const db = await this.getDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction([KV_STORE_NAME], 'readwrite');
      const store = tx.objectStore(KV_STORE_NAME);

      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB batch transaction failed.'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB batch transaction aborted.'));

      for (const op of queued) {
        const keyBuf = toOwnedArrayBuffer(encodeKvKey(op.key));
        if (op.kind === 'set') {
          store.put(op.value, keyBuf);
        } else {
          store.delete(keyBuf);
        }
      }
    });
  }
}

/**
 * Transactional, spec-compliant IndexedDB KvDriver for @earthstar/willow.
 * Fixes two upstream @earthstar/willow@0.6.1 KvDriverIndexedDB bugs:
 * 1. Short-circuits empty/inverted ranges (`start >= end`) before calling `IDBKeyRange.bound()`.
 * 2. Awaits `transaction.oncomplete` in `batch().commit()` so write-ahead flags stay atomic.
 */
export class IndexedDbKvDriver implements KvDriver {
  private readonly dbPromise: Promise<IDBDatabase>;
  private readonly keyRangeApi: typeof IDBKeyRange;

  constructor(
    dbName: string,
    options?: {
      indexedDB?: IDBFactory;
      keyRangeApi?: typeof IDBKeyRange;
    },
  ) {
    const idb = options?.indexedDB ?? globalThis.indexedDB;
    if (!idb) {
      throw new Error('IndexedDB is not available in this runtime.');
    }
    this.keyRangeApi = options?.keyRangeApi ?? globalThis.IDBKeyRange;

    this.dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      const request = idb.open(dbName, 1);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(KV_STORE_NAME)) {
          db.createObjectStore(KV_STORE_NAME);
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () =>
        reject(request.error ?? new Error(`Failed to open IndexedDB "${dbName}".`));
    });
  }

  public async get<Value>(key: KvKey): Promise<Value | undefined> {
    const db = await this.dbPromise;
    const keyBuf = toOwnedArrayBuffer(encodeKvKey(key));

    return new Promise<Value | undefined>((resolve, reject) => {
      const tx = db.transaction([KV_STORE_NAME], 'readonly');
      const req = tx.objectStore(KV_STORE_NAME).get(keyBuf);
      req.onsuccess = () => resolve(req.result as Value | undefined);
      req.onerror = () => reject(req.error ?? new Error('IndexedDB get failed.'));
    });
  }

  public async set<Value>(key: KvKey, value: Value): Promise<void> {
    const db = await this.dbPromise;
    const keyBuf = toOwnedArrayBuffer(encodeKvKey(key));

    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction([KV_STORE_NAME], 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB set failed.'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB set aborted.'));
      tx.objectStore(KV_STORE_NAME).put(value, keyBuf);
    });
  }

  public async delete(key: KvKey): Promise<boolean> {
    const db = await this.dbPromise;
    const keyBuf = toOwnedArrayBuffer(encodeKvKey(key));

    return new Promise<boolean>((resolve, reject) => {
      const tx = db.transaction([KV_STORE_NAME], 'readwrite');
      const store = tx.objectStore(KV_STORE_NAME);
      let existed = false;

      tx.oncomplete = () => resolve(existed);
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB delete failed.'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB delete aborted.'));

      const countReq = store.count(keyBuf);
      countReq.onsuccess = () => {
        existed = countReq.result > 0;
        if (existed) {
          store.delete(keyBuf);
        }
      };
    });
  }

  public async *list<Value>(
    selector: KvSelector,
    opts?: {
      reverse?: boolean;
      limit?: number;
      batchSize?: number;
    },
  ): AsyncIterable<{ key: KvKey; value: Value }> {
    const resolved = toIdbKeyRange(selector, this.keyRangeApi);
    if (resolved.empty) {
      return;
    }
    if (opts?.limit !== undefined && opts.limit <= 0) {
      return;
    }

    const db = await this.dbPromise;
    const direction: IDBCursorDirection = opts?.reverse ? 'prev' : 'next';
    const limit = opts?.limit;

    const collected = await new Promise<Array<{ key: KvKey; value: Value }>>((resolve, reject) => {
      const rows: Array<{ key: KvKey; value: Value }> = [];
      const tx = db.transaction([KV_STORE_NAME], 'readonly');
      const store = tx.objectStore(KV_STORE_NAME);
      const cursorReq = store.openCursor(resolved.range, direction);

      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB list transaction failed.'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB list transaction aborted.'));

      cursorReq.onsuccess = () => {
        const cursor = cursorReq.result;
        if (!cursor) {
          resolve(rows);
          return;
        }
        const keyBytes = keyToUint8Array(cursor.key);
        if (keyBytes) {
          rows.push({
            key: decodeKvKey(keyBytes),
            value: cursor.value as Value,
          });
        }
        if (limit !== undefined && rows.length >= limit) {
          resolve(rows);
          return;
        }
        cursor.continue();
      };
      cursorReq.onerror = () => reject(cursorReq.error ?? new Error('IndexedDB cursor failed.'));
    });

    for (const row of collected) {
      yield row;
    }
  }

  public batch(): KvBatch {
    return new IndexedDbKvBatch(() => this.dbPromise);
  }

  public async clear(): Promise<void> {
    const db = await this.dbPromise;
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction([KV_STORE_NAME], 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB clear failed.'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB clear aborted.'));
      tx.objectStore(KV_STORE_NAME).clear();
    });
  }

  public async close(): Promise<void> {
    const db = await this.dbPromise;
    db.close();
  }
}
