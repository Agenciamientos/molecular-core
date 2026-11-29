import { utf8ToBytes } from './bytes.js';

/**
 * Deterministic canonical JSON serialization (sorted object keys, no whitespace)
 * so cryptographic signatures over structured objects remain reproducible
 * across runtimes and key insertion orders.
 */
export function canonicalJsonStringify(value: unknown): string {
  return serializeValue(value);
}

export function canonicalJsonBytes(value: unknown): Uint8Array {
  return utf8ToBytes(canonicalJsonStringify(value));
}

function serializeValue(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new TypeError('Canonical JSON does not allow non-finite numbers.');
    }
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : serializeValue(item)));
    return `[${items.join(',')}]`;
  }

  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();

  const pairs = keys.map((key) => `${JSON.stringify(key)}:${serializeValue(record[key])}`);
  return `{${pairs.join(',')}}`;
}
