import crypto from 'node:crypto';
import zlib from 'node:zlib';

import { z } from 'zod';

const BUNDLE_MAGIC = Buffer.from('MOLBAK01', 'ascii');
const ENVELOPE_MAGIC = Buffer.from('MOLENC01', 'ascii');
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;

export interface SnapshotManifestFile {
  relativePath: string;
  sizeBytes: number;
  sha256: string;
}

export interface SnapshotManifest {
  version: 1;
  createdAt: string;
  serverVersion: string;
  includesLocalMedia: boolean;
  files: SnapshotManifestFile[];
}

export interface SnapshotBundleFile {
  relativePath: string;
  bytes: Uint8Array;
}

const SnapshotManifestSchema = z.object({
  version: z.literal(1),
  createdAt: z.string().min(1),
  serverVersion: z.string().min(1),
  includesLocalMedia: z.boolean(),
  files: z.array(
    z.object({
      relativePath: z.string().min(1),
      sizeBytes: z.number().int().nonnegative(),
      sha256: z.string().regex(/^[0-9a-f]{64}$/),
    }),
  ),
});

export function parseBackupKey(raw: string): Uint8Array {
  const trimmed = raw.trim();
  const b64 = Buffer.from(trimmed, 'base64url');
  if (b64.length === 32) {
    return new Uint8Array(b64);
  }
  const hex = Buffer.from(trimmed, 'hex');
  if (hex.length === 32) {
    return new Uint8Array(hex);
  }
  throw new Error('MOLECULAR_BACKUP_KEY must be a 32-byte base64url or 64-char hex string.');
}

/**
 * Strictly allowlists relative paths permitted inside a Molecular cold snapshot.
 * Prevents path traversal and ensures server secrets (e.g. `.dev-vault-kek`) are never archived.
 */
export function isAllowedSnapshotRelativePath(relPath: string): boolean {
  if (
    !relPath ||
    relPath.startsWith('/') ||
    relPath.endsWith('/') ||
    relPath.includes('\\') ||
    relPath.includes('\0')
  ) {
    return false;
  }

  const segments = relPath.split('/');
  if (segments.some((seg) => seg === '' || seg === '.' || seg === '..')) {
    return false;
  }

  if (relPath === 'control-plane.sqlite' || relPath === 'willow.sqlite') {
    return true;
  }
  if (relPath.startsWith('payloads/') || relPath.startsWith('media/')) {
    return segments.length >= 2;
  }

  return false;
}

function sha256HexBytes(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

export function packSnapshotBundle(options: {
  files: SnapshotBundleFile[];
  createdAt?: string;
  serverVersion?: string;
  includesLocalMedia: boolean;
}): { manifest: SnapshotManifest; bundleBytes: Uint8Array } {
  const seen = new Set<string>();
  const manifestFiles: SnapshotManifestFile[] = [];
  const sortedFiles = [...options.files].sort((a, b) =>
    a.relativePath.localeCompare(b.relativePath),
  );

  let totalFileBytes = 0;
  for (const file of sortedFiles) {
    if (!isAllowedSnapshotRelativePath(file.relativePath)) {
      throw new Error(`Disallowed snapshot file path: "${file.relativePath}".`);
    }
    if (seen.has(file.relativePath)) {
      throw new Error(`Duplicate snapshot file path: "${file.relativePath}".`);
    }
    seen.add(file.relativePath);
    manifestFiles.push({
      relativePath: file.relativePath,
      sizeBytes: file.bytes.byteLength,
      sha256: sha256HexBytes(file.bytes),
    });
    totalFileBytes += file.bytes.byteLength;
  }

  const manifest: SnapshotManifest = {
    version: 1,
    createdAt: options.createdAt ?? new Date().toISOString(),
    serverVersion: options.serverVersion ?? '0.1.0',
    includesLocalMedia: options.includesLocalMedia,
    files: manifestFiles,
  };

  const manifestBuf = Buffer.from(JSON.stringify(manifest), 'utf8');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(manifestBuf.byteLength, 0);

  const out = Buffer.alloc(BUNDLE_MAGIC.byteLength + 4 + manifestBuf.byteLength + totalFileBytes);
  let offset = 0;
  BUNDLE_MAGIC.copy(out, offset);
  offset += BUNDLE_MAGIC.byteLength;
  lenBuf.copy(out, offset);
  offset += 4;
  manifestBuf.copy(out, offset);
  offset += manifestBuf.byteLength;

  for (const file of sortedFiles) {
    Buffer.from(file.bytes.buffer, file.bytes.byteOffset, file.bytes.byteLength).copy(out, offset);
    offset += file.bytes.byteLength;
  }

  return {
    manifest,
    bundleBytes: new Uint8Array(out),
  };
}

export function unpackSnapshotBundle(bundleBytes: Uint8Array): {
  manifest: SnapshotManifest;
  files: SnapshotBundleFile[];
} {
  const buf = Buffer.from(bundleBytes.buffer, bundleBytes.byteOffset, bundleBytes.byteLength);
  if (buf.byteLength < BUNDLE_MAGIC.byteLength + 4) {
    throw new Error('Snapshot bundle is truncated.');
  }
  if (!buf.subarray(0, BUNDLE_MAGIC.byteLength).equals(BUNDLE_MAGIC)) {
    throw new Error('Invalid snapshot bundle magic header.');
  }

  const manifestLen = buf.readUInt32BE(BUNDLE_MAGIC.byteLength);
  const manifestStart = BUNDLE_MAGIC.byteLength + 4;
  const manifestEnd = manifestStart + manifestLen;
  if (manifestEnd > buf.byteLength) {
    throw new Error('Snapshot manifest length exceeds bundle size.');
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(buf.subarray(manifestStart, manifestEnd).toString('utf8'));
  } catch {
    throw new Error('Snapshot manifest is not valid JSON.');
  }

  const parsed = SnapshotManifestSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new Error(`Invalid snapshot manifest: ${parsed.error.message}`);
  }

  const manifest = parsed.data;
  const seen = new Set<string>();
  const files: SnapshotBundleFile[] = [];
  let offset = manifestEnd;

  for (const meta of manifest.files) {
    if (!isAllowedSnapshotRelativePath(meta.relativePath)) {
      throw new Error(`Snapshot contains disallowed file path: "${meta.relativePath}".`);
    }
    if (seen.has(meta.relativePath)) {
      throw new Error(`Snapshot contains duplicate file path: "${meta.relativePath}".`);
    }
    seen.add(meta.relativePath);

    const end = offset + meta.sizeBytes;
    if (end > buf.byteLength) {
      throw new Error(`Snapshot file "${meta.relativePath}" is truncated.`);
    }

    const slice = Uint8Array.from(buf.subarray(offset, end));
    offset = end;

    const actualSha = sha256HexBytes(slice);
    if (actualSha !== meta.sha256) {
      throw new Error(`Checksum mismatch for snapshot file "${meta.relativePath}".`);
    }

    files.push({
      relativePath: meta.relativePath,
      bytes: slice,
    });
  }

  if (offset !== buf.byteLength) {
    throw new Error('Snapshot bundle contains unexpected trailing bytes.');
  }

  return { manifest, files };
}

/**
 * Compresses and encrypts a snapshot bundle using AES-256-GCM with the header bound as AAD.
 */
export function encryptSnapshotEnvelope(
  bundleBytes: Uint8Array,
  key: Uint8Array,
  keyId: string = 'backup-v1',
): Uint8Array {
  if (key.byteLength !== 32) {
    throw new Error('Backup encryption key must be exactly 32 bytes.');
  }
  const keyIdBuf = Buffer.from(keyId, 'utf8');
  if (keyIdBuf.byteLength === 0 || keyIdBuf.byteLength > 255) {
    throw new Error('Backup keyId must be 1–255 UTF-8 bytes.');
  }

  const compressed = zlib.gzipSync(bundleBytes, { level: 6 });
  const header = Buffer.concat([ENVELOPE_MAGIC, Buffer.from([keyIdBuf.byteLength]), keyIdBuf]);
  const iv = crypto.randomBytes(IV_LENGTH_BYTES);

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(header);
  const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return new Uint8Array(Buffer.concat([header, iv, authTag, ciphertext]));
}

/**
 * Verifies the AES-256-GCM envelope (authenticating magic, keyId, and ciphertext)
 * and decompresses the inner snapshot bundle.
 */
export function decryptSnapshotEnvelope(
  encryptedBytes: Uint8Array,
  key: Uint8Array,
): { keyId: string; bundleBytes: Uint8Array } {
  if (key.byteLength !== 32) {
    throw new Error('Backup decryption key must be exactly 32 bytes.');
  }
  const buf = Buffer.from(
    encryptedBytes.buffer,
    encryptedBytes.byteOffset,
    encryptedBytes.byteLength,
  );
  if (buf.byteLength < ENVELOPE_MAGIC.byteLength + 1 + IV_LENGTH_BYTES + AUTH_TAG_LENGTH_BYTES) {
    throw new Error('Encrypted snapshot is truncated.');
  }
  if (!buf.subarray(0, ENVELOPE_MAGIC.byteLength).equals(ENVELOPE_MAGIC)) {
    throw new Error('Invalid encrypted snapshot magic header.');
  }

  const keyIdLen = buf.readUInt8(ENVELOPE_MAGIC.byteLength);
  const headerLen = ENVELOPE_MAGIC.byteLength + 1 + keyIdLen;
  if (keyIdLen === 0 || buf.byteLength < headerLen + IV_LENGTH_BYTES + AUTH_TAG_LENGTH_BYTES) {
    throw new Error('Malformed encrypted snapshot header.');
  }

  const header = buf.subarray(0, headerLen);
  const keyId = buf.subarray(ENVELOPE_MAGIC.byteLength + 1, headerLen).toString('utf8');
  const ivStart = headerLen;
  const tagStart = ivStart + IV_LENGTH_BYTES;
  const ctStart = tagStart + AUTH_TAG_LENGTH_BYTES;

  const iv = buf.subarray(ivStart, tagStart);
  const authTag = buf.subarray(tagStart, ctStart);
  const ciphertext = buf.subarray(ctStart);

  let compressed: Buffer;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(header);
    decipher.setAuthTag(authTag);
    compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('Failed to decrypt snapshot: wrong backup key or corrupted ciphertext.');
  }

  try {
    const bundleBytes = zlib.gunzipSync(compressed);
    return { keyId, bundleBytes: new Uint8Array(bundleBytes) };
  } catch {
    throw new Error('Failed to decompress decrypted snapshot payload.');
  }
}
