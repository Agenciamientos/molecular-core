import type { KvKey } from '@earthstar/willow';

const TAG_UINT8ARRAY = 0x01;
const TAG_STRING = 0x02;
const TAG_NUMBER = 0x03;
const TAG_BOOLEAN = 0x04;

export interface KvSelector {
  prefix?: KvKey;
  start?: KvKey;
  end?: KvKey;
}

export interface KvSelectorBounds {
  lower: Uint8Array | null;
  upper: Uint8Array | null;
  empty: boolean;
}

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

function readEscapedBytes(
  buf: Uint8Array,
  offset: number,
): { bytes: Uint8Array; nextOffset: number } {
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
      throw new Error('Corrupt escaped byte sequence in Willow KvKey.');
    }
    bytes.push(b);
    i += 1;
  }
  throw new Error('Unterminated byte sequence in Willow KvKey.');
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

export function incrementPrefix(prefix: Uint8Array): Uint8Array | null {
  for (let i = prefix.length - 1; i >= 0; i--) {
    if (prefix[i]! < 0xff) {
      const upper = prefix.slice(0, i + 1);
      upper[i] = upper[i]! + 1;
      return upper;
    }
  }
  return null;
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i]! !== b[i]!) {
      return a[i]! - b[i]!;
    }
  }
  return a.length - b.length;
}

/**
 * Resolves Willow `prefix` / `start` (inclusive) / `end` (exclusive) selectors into
 * encoded binary bounds, explicitly marking empty/inverted ranges (`lower >= upper`).
 */
export function resolveKvSelectorBounds(selector: KvSelector): KvSelectorBounds {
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
