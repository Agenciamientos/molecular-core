import type { DatabaseSync } from 'node:sqlite';
import v8 from 'node:v8';

import type { KvBatch, KvDriver, KvKey } from '@earthstar/willow';

import { decodeKvKey, encodeKvKey, resolveKvSelectorBounds } from './kv-key-codec.js';

export { decodeKvKey, encodeKvKey };

/**
 * Copies any Uint8Array returned by v8.deserialize() into its own zero-offset ArrayBuffer.
 * Required because @earthstar/willow's TripleStorage calls `new DataView(encoded.buffer)`
 * without passing `encoded.byteOffset`.
 */
function normalizeDeserializedValue<T>(value: T): T {
  if (value instanceof Uint8Array) {
    return value.slice() as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => normalizeDeserializedValue(item)) as unknown as T;
  }
  if (value !== null && typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto === Object.prototype || proto === null) {
      const obj = value as Record<string, unknown>;
      for (const key of Object.keys(obj)) {
        obj[key] = normalizeDeserializedValue(obj[key]);
      }
    }
  }
  return value;
}

export function initWillowKvSchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS willow_kv (
      space_did TEXT NOT NULL,
      key_bytes BLOB NOT NULL,
      value_bytes BLOB NOT NULL,
      PRIMARY KEY (space_did, key_bytes)
    ) WITHOUT ROWID;
  `);
}

/**
 * Node 22 node:sqlite-backed KvDriver for @earthstar/willow persistence.
 */
export class SqliteKvDriver implements KvDriver {
  private readonly db: DatabaseSync;
  private readonly spaceDid: string;

  constructor(db: DatabaseSync, spaceDid: string) {
    this.db = db;
    this.spaceDid = spaceDid;
  }

  public async get<Value>(key: KvKey): Promise<Value | undefined> {
    const encodedKey = encodeKvKey(key);
    const row = this.db
      .prepare('SELECT value_bytes FROM willow_kv WHERE space_did = ? AND key_bytes = ?')
      .get(this.spaceDid, encodedKey) as { value_bytes: Uint8Array } | undefined;

    if (!row) {
      return undefined;
    }
    return normalizeDeserializedValue(v8.deserialize(row.value_bytes) as Value);
  }

  public async set<Value>(key: KvKey, value: Value): Promise<void> {
    const encodedKey = encodeKvKey(key);
    const encodedValue = new Uint8Array(v8.serialize(value));
    this.db
      .prepare(
        `INSERT INTO willow_kv (space_did, key_bytes, value_bytes)
         VALUES (?, ?, ?)
         ON CONFLICT(space_did, key_bytes) DO UPDATE SET value_bytes = excluded.value_bytes`,
      )
      .run(this.spaceDid, encodedKey, encodedValue);
  }

  public async delete(key: KvKey): Promise<boolean> {
    const encodedKey = encodeKvKey(key);
    const res = this.db
      .prepare('DELETE FROM willow_kv WHERE space_did = ? AND key_bytes = ?')
      .run(this.spaceDid, encodedKey);
    return Number(res.changes) > 0;
  }

  public async *list<Value>(
    selector: { start?: KvKey; end?: KvKey; prefix?: KvKey },
    opts: { reverse?: boolean; limit?: number; batchSize?: number } = {},
  ): AsyncIterable<{ key: KvKey; value: Value }> {
    const { lower, upper, empty } = resolveKvSelectorBounds(selector);
    if (empty) {
      return;
    }

    const clauses: string[] = ['space_did = ?'];
    const params: Array<string | number | Uint8Array> = [this.spaceDid];

    if (lower) {
      clauses.push('key_bytes >= ?');
      params.push(lower);
    }
    if (upper) {
      clauses.push('key_bytes < ?');
      params.push(upper);
    }

    const direction = opts.reverse ? 'DESC' : 'ASC';
    let sql = `SELECT key_bytes, value_bytes FROM willow_kv WHERE ${clauses.join(' AND ')} ORDER BY key_bytes ${direction}`;
    if (opts.limit !== undefined) {
      sql += ' LIMIT ?';
      params.push(opts.limit);
    }

    const rows = this.db.prepare(sql).all(...params) as Array<{
      key_bytes: Uint8Array;
      value_bytes: Uint8Array;
    }>;

    for (const row of rows) {
      yield {
        key: decodeKvKey(new Uint8Array(row.key_bytes)),
        value: normalizeDeserializedValue(v8.deserialize(row.value_bytes) as Value),
      };
    }
  }

  public async clear(opts?: { prefix?: KvKey; start?: KvKey; end?: KvKey }): Promise<void> {
    if (!opts) {
      this.db.prepare('DELETE FROM willow_kv WHERE space_did = ?').run(this.spaceDid);
      return;
    }

    const { lower, upper, empty } = resolveKvSelectorBounds(opts);
    if (empty) {
      return;
    }

    const clauses: string[] = ['space_did = ?'];
    const params: Array<string | Uint8Array> = [this.spaceDid];
    if (lower) {
      clauses.push('key_bytes >= ?');
      params.push(lower);
    }
    if (upper) {
      clauses.push('key_bytes < ?');
      params.push(upper);
    }

    this.db.prepare(`DELETE FROM willow_kv WHERE ${clauses.join(' AND ')}`).run(...params);
  }

  public batch(): KvBatch {
    const operations: Array<
      { kind: 'set'; key: KvKey; value: unknown } | { kind: 'delete'; key: KvKey }
    > = [];

    return {
      set: <Value>(key: KvKey, value: Value) => {
        operations.push({ kind: 'set', key, value });
      },
      delete: (key: KvKey) => {
        operations.push({ kind: 'delete', key });
      },
      commit: async () => {
        if (operations.length === 0) {
          return;
        }
        const upsert = this.db.prepare(
          `INSERT INTO willow_kv (space_did, key_bytes, value_bytes)
           VALUES (?, ?, ?)
           ON CONFLICT(space_did, key_bytes) DO UPDATE SET value_bytes = excluded.value_bytes`,
        );
        const remove = this.db.prepare(
          'DELETE FROM willow_kv WHERE space_did = ? AND key_bytes = ?',
        );

        this.db.exec('BEGIN IMMEDIATE;');
        try {
          for (const op of operations) {
            const encodedKey = encodeKvKey(op.key);
            if (op.kind === 'set') {
              const encodedVal = new Uint8Array(v8.serialize(op.value));
              upsert.run(this.spaceDid, encodedKey, encodedVal);
            } else {
              remove.run(this.spaceDid, encodedKey);
            }
          }
          this.db.exec('COMMIT;');
        } catch (err) {
          try {
            this.db.exec('ROLLBACK;');
          } catch {
            // ignore
          }
          throw err;
        }
      },
    };
  }

  /** Returns approximate byte usage of KV metadata rows for this Space. */
  public getMetadataBytes(): number {
    const row = this.db
      .prepare(
        'SELECT COALESCE(SUM(LENGTH(key_bytes) + LENGTH(value_bytes)), 0) AS bytes FROM willow_kv WHERE space_did = ?',
      )
      .get(this.spaceDid) as { bytes: number };
    return Number(row.bytes);
  }
}
