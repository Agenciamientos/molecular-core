import type { DatabaseSync } from 'node:sqlite';
import v8 from 'node:v8';

import type { KvBatch, KvDriver, KvKey } from '@earthstar/willow';

const TAG_UINT8ARRAY = 0x01;
const TAG_STRING = 0x02;
const TAG_NUMBER = 0x03;
const TAG_BOOLEAN = 0x04;

function writeEscapedBytes(out: number[], bytes: Uint8Array): void {
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b === 0x00) {
      out.push(0x00, 0xff);
    } else {
      out.push(b);
    }
  }
  out.push(0x00, 0x00);
}

function readEscapedBytes(buf: Uint8Array, offset: number): { bytes: Uint8Array; nextOffset: number } {
  const bytes: number[] = [];
  let i = offset;
  while (i < buf.length) {
    const b = buf[i]!;
    if (b === 0x00) {
      const next = buf[i + 1];
      if (next === 0x00) {
        return { bytes: new Uint8Array(bytes), nextOffset: i + 2 };
      }
      if (next === 0xff) {
        bytes.push(0x00);
        i += 2;
        continue;
      }
      throw new Error('Corrupt escaped byte sequence in SqliteKvDriver key.');
    }
    bytes.push(b);
    i += 1;
  }
  throw new Error('Unterminated byte sequence in SqliteKvDriver key.');
}

function encodeOrderPreservingFloat64(value: number): Uint8Array {
  const normalized = Object.is(value, -0) ? 0 : value;
  const buf = new ArrayBuffer(8);
  new DataView(buf).setFloat64(0, normalized, false);
  const bytes = new Uint8Array(buf);
  if ((bytes[0]! & 0x80) === 0) {
    bytes[0] = bytes[0]! ^ 0x80;
  } else {
    for (let i = 0; i < 8; i++) {
      bytes[i] = bytes[i]! ^ 0xff;
    }
  }
  return bytes;
}

function decodeOrderPreservingFloat64(bytes: Uint8Array): number {
  const copy = bytes.slice();
  if ((copy[0]! & 0x80) !== 0) {
    copy[0] = copy[0]! ^ 0x80;
  } else {
    for (let i = 0; i < 8; i++) {
      copy[i] = copy[i]! ^ 0xff;
    }
  }
  return new DataView(copy.buffer, copy.byteOffset, 8).getFloat64(0, false);
}

/**
 * Encodes a Willow KvKey into an order-preserving binary BLOB matching Willow's
 * compareKeys() ordering (Uint8Array < string < number < boolean) and prefix semantics.
 */
export function encodeKvKey(key: KvKey): Uint8Array {
  const out: number[] = [];

  for (const part of key) {
    if (part instanceof Uint8Array) {
      out.push(TAG_UINT8ARRAY);
      writeEscapedBytes(out, part);
    } else if (typeof part === 'string') {
      out.push(TAG_STRING);
      const utf16 = new Uint8Array(part.length * 2);
      for (let i = 0; i < part.length; i++) {
        const code = part.charCodeAt(i);
        utf16[i * 2] = (code >> 8) & 0xff;
        utf16[i * 2 + 1] = code & 0xff;
      }
      writeEscapedBytes(out, utf16);
    } else if (typeof part === 'number') {
      out.push(TAG_NUMBER);
      const encoded = encodeOrderPreservingFloat64(part);
      for (let i = 0; i < 8; i++) {
        out.push(encoded[i]!);
      }
    } else if (typeof part === 'boolean') {
      out.push(TAG_BOOLEAN, part ? 0x01 : 0x00);
    } else {
      throw new TypeError(`Unsupported KvKey part type: ${typeof part}`);
    }
  }

  return new Uint8Array(out);
}

export function decodeKvKey(encoded: Uint8Array): KvKey {
  const key: KvKey = [];
  let offset = 0;

  while (offset < encoded.length) {
    const tag = encoded[offset]!;
    offset += 1;

    if (tag === TAG_UINT8ARRAY) {
      const { bytes, nextOffset } = readEscapedBytes(encoded, offset);
      key.push(bytes);
      offset = nextOffset;
    } else if (tag === TAG_STRING) {
      const { bytes, nextOffset } = readEscapedBytes(encoded, offset);
      let str = '';
      for (let i = 0; i < bytes.length; i += 2) {
        const code = ((bytes[i] ?? 0) << 8) | (bytes[i + 1] ?? 0);
        str += String.fromCharCode(code);
      }
      key.push(str);
      offset = nextOffset;
    } else if (tag === TAG_NUMBER) {
      key.push(decodeOrderPreservingFloat64(encoded.subarray(offset, offset + 8)));
      offset += 8;
    } else if (tag === TAG_BOOLEAN) {
      key.push(encoded[offset] === 0x01);
      offset += 1;
    } else {
      throw new Error(`Unknown KvKey part tag: 0x${tag.toString(16)}`);
    }
  }

  return key;
}

function incrementPrefix(prefix: Uint8Array): Uint8Array | null {
  for (let i = prefix.length - 1; i >= 0; i--) {
    if (prefix[i]! < 0xff) {
      const upper = prefix.slice(0, i + 1);
      upper[i] = upper[i]! + 1;
      return upper;
    }
  }
  return null;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i]! !== b[i]!) {
      return a[i]! - b[i]!;
    }
  }
  return a.length - b.length;
}

function resolveBounds(selector: {
  prefix?: KvKey;
  start?: KvKey;
  end?: KvKey;
}): { lower: Uint8Array | null; upper: Uint8Array | null; empty: boolean } {
  let lower: Uint8Array | null = null;
  let upper: Uint8Array | null = null;

  if (selector.prefix && selector.prefix.length > 0) {
    const encodedPrefix = encodeKvKey(selector.prefix);
    lower = encodedPrefix;
    upper = incrementPrefix(encodedPrefix);
  }

  if (selector.start && selector.start.length > 0) {
    const encodedStart = encodeKvKey(selector.start);
    if (!lower || compareBytes(encodedStart, lower) > 0) {
      lower = encodedStart;
    }
  }

  if (selector.end && selector.end.length > 0) {
    const encodedEnd = encodeKvKey(selector.end);
    if (!upper || compareBytes(encodedEnd, upper) < 0) {
      upper = encodedEnd;
    }
  }

  if (lower && upper && compareBytes(lower, upper) >= 0) {
    return { lower, upper, empty: true };
  }

  return { lower, upper, empty: false };
}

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
 * Node 22 node:sqlite-backed KvDriver for @earthstar/willow blind seeding.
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
    const { lower, upper, empty } = resolveBounds(selector);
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

    const { lower, upper, empty } = resolveBounds(opts);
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
