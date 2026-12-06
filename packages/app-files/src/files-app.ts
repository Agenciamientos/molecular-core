import type { SpaceClient } from '@molecular/core';
import {
  AuthorRefSchema,
  isValidEd25519DidKey,
  type SpaceChangeEvent,
} from '@molecular/protocol';
import { z } from 'zod';

export const DEFAULT_FILES_APP_ID = 'files' as const;
export const FILE_RECORD_SCHEMA_URI = 'https://molecular.spec/apps/files/record/v1';
export const DEFAULT_FILE_CHUNK_BYTES = 65_536;
export const MIN_FILE_CHUNK_BYTES = 4_096;
export const MAX_FILE_CHUNK_BYTES = 262_144;

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

const Sha256HexSchema = z
  .string()
  .regex(/^[0-9a-f]{64}$/, 'Invalid SHA-256 hex digest.');

/**
 * Normalizes an optional relative folder path (e.g. "/Lectures//Week 1/" -> "Lectures/Week 1").
 * Rejects path traversal segments ("." or "..") and returns undefined if empty.
 */
export function normalizeFolderPath(raw?: string | null): string | undefined {
  if (!raw) {
    return undefined;
  }
  const segments = raw
    .replace(/\\/g, '/')
    .split('/')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (segments.length === 0) {
    return undefined;
  }
  for (const segment of segments) {
    if (segment === '.' || segment === '..') {
      throw new Error('Folder path cannot contain "." or ".." segments.');
    }
  }
  const normalized = segments.join('/');
  if (normalized.length > 200) {
    throw new Error('Folder path exceeds 200 characters.');
  }
  return normalized;
}

/**
 * Sanitizes a display filename by stripping path separators and control characters.
 */
export function sanitizeFileName(raw: string): string {
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[\\/]+/g, '_')
    .trim();
  if (cleaned.length === 0) {
    throw new Error('File name cannot be empty.');
  }
  return cleaned.slice(0, 200);
}

/**
 * Computes lowercase hex SHA-256 over raw bytes or a Blob using WebCrypto.
 */
export async function computeSha256Hex(data: Uint8Array | Blob): Promise<string> {
  const buffer =
    data instanceof Uint8Array
      ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
      : await data.arrayBuffer();
  const digest = await globalThis.crypto.subtle.digest('SHA-256', buffer as ArrayBuffer);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

export const FileRecordInputSchema = z.object({
  name: z.string().trim().min(1).max(200),
  folder: z.string().trim().max(200).optional(),
  mimeType: z.string().trim().min(1).max(120).optional(),
  sizeBytes: z.number().int().nonnegative(),
  sha256: Sha256HexSchema,
  chunkSize: z.number().int().min(MIN_FILE_CHUNK_BYTES).max(MAX_FILE_CHUNK_BYTES).optional(),
  description: z.string().trim().min(1).max(1000).optional(),
  authorLabel: z.string().trim().min(1).max(80).optional(),
  author: AuthorRefSchema.optional(),
});
export type FileRecordInput = z.infer<typeof FileRecordInputSchema>;

export const FileRecordSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1).max(200),
  folder: z.string().min(1).max(200).optional(),
  mimeType: z.string().min(1).max(120),
  sizeBytes: z.number().int().nonnegative(),
  sha256: Sha256HexSchema,
  chunkSize: z.number().int().min(MIN_FILE_CHUNK_BYTES).max(MAX_FILE_CHUNK_BYTES),
  chunkCount: z.number().int().nonnegative(),
  description: z.string().optional(),
  authorDid: DidKeySchema,
  authorLabel: z.string().optional(),
  author: AuthorRefSchema.optional(),
  createdAt: z.string().datetime(),
});
export type FileRecord = z.infer<typeof FileRecordSchema>;

export interface FilesAppOptions {
  space: SpaceClient;
  appId?: string;
  /**
   * When true, new file metadata records are written under `/apps/<appId>/by/<authorDid>/<fileId>`
   * so `ownOnlyApps` UCANs and Control Log author isolation prevent non-steward members
   * from overwriting or deleting other members' files (ADR-014 Stage 18b).
   */
  authorScoped?: boolean;
}

export interface ListFilesOptions {
  folder?: string;
  limit?: number;
  reverse?: boolean;
}

function createSortableFileId(timestampMs: number): string {
  const paddedTs = String(timestampMs).padStart(15, '0');
  const suffix = globalThis.crypto.randomUUID().slice(0, 8);
  return `${paddedTs}-${suffix}`;
}

/**
 * Permissioned Space P2P File Repository metadata index backed by Willow.
 *
 * Only tiny encrypted metadata records live in Willow; actual file bytes live
 * exclusively on members' Browser P2P Disks (OPFS) and transfer over WebRTC.
 */
export class FilesApp {
  private readonly space: SpaceClient;
  private readonly appId: string;
  private readonly authorScoped: boolean;

  constructor(options: FilesAppOptions) {
    this.space = options.space;
    this.appId = options.appId ?? DEFAULT_FILES_APP_ID;
    this.authorScoped = options.authorScoped ?? false;
  }

  private storageKeyForNewRecord(id: string): string {
    return this.authorScoped ? `by/${this.space.actor.did}/${id}` : id;
  }

  private async resolveFileEntry(
    id: string,
  ): Promise<{ storageKey: string; record: FileRecord } | null> {
    const ownKey = `by/${this.space.actor.did}/${id}`;
    const candidateKeys = this.authorScoped ? [ownKey, id] : [id, ownKey];
    for (const key of candidateKeys) {
      const raw = await this.space.getAppJson<unknown>(this.appId, key, 'private');
      if (raw) {
        const parsed = FileRecordSchema.safeParse(raw);
        if (parsed.success) {
          return { storageKey: key, record: parsed.data };
        }
      }
    }
    const items = await this.space.listAppJson<unknown>(this.appId, 'private');
    for (const item of items) {
      const parsed = FileRecordSchema.safeParse(item.data);
      if (parsed.success && parsed.data.id === id) {
        return { storageKey: item.id, record: parsed.data };
      }
    }
    return null;
  }

  public async publishFile(
    input: FileRecordInput,
    options?: { allowDuplicate?: boolean },
  ): Promise<FileRecord> {
    const parsed = FileRecordInputSchema.parse(input);
    const now = Date.now();
    const chunkSize = parsed.chunkSize ?? DEFAULT_FILE_CHUNK_BYTES;
    const chunkCount = parsed.sizeBytes === 0 ? 0 : Math.ceil(parsed.sizeBytes / chunkSize);
    const folder = normalizeFolderPath(parsed.folder);
    const name = sanitizeFileName(parsed.name);
    const normalizedSha = parsed.sha256.toLowerCase();

    if (!options?.allowDuplicate) {
      const existing = await this.listFiles({ reverse: false });
      const match = existing.find(
        (r) =>
          (r.folder ?? '') === (folder ?? '') &&
          r.name === name &&
          r.sha256.toLowerCase() === normalizedSha,
      );
      if (match) {
        return match;
      }
    }

    const record: FileRecord = FileRecordSchema.parse({
      id: createSortableFileId(now),
      name,
      ...(folder ? { folder } : {}),
      mimeType: parsed.mimeType || 'application/octet-stream',
      sizeBytes: parsed.sizeBytes,
      sha256: normalizedSha,
      chunkSize,
      chunkCount,
      ...(parsed.description ? { description: parsed.description } : {}),
      authorDid: this.space.actor.did,
      ...(parsed.authorLabel ? { authorLabel: parsed.authorLabel } : {}),
      ...(parsed.author ? { author: parsed.author } : {}),
      createdAt: new Date(now).toISOString(),
    });

    await this.space.putAppJson(
      this.appId,
      this.storageKeyForNewRecord(record.id),
      record,
      'private',
    );

    return record;
  }

  /**
   * Collapses duplicate FileRecord entries sharing the exact same (folder, name, sha256),
   * keeping the earliest canonical record and deleting redundant metadata entries.
   */
  public async deduplicateFiles(): Promise<{ removedIds: string[]; keptCount: number }> {
    const all = await this.listFiles({ reverse: false });
    const seen = new Set<string>();
    const removedIds: string[] = [];
    let keptCount = 0;

    for (const rec of all) {
      const key = `${rec.folder ?? ''}::${rec.name}::${rec.sha256.toLowerCase()}`;
      if (seen.has(key)) {
        await this.deleteFile(rec.id);
        removedIds.push(rec.id);
      } else {
        seen.add(key);
        keptCount += 1;
      }
    }

    return { removedIds, keptCount };
  }

  public async getFile(id: string): Promise<FileRecord | null> {
    const resolved = await this.resolveFileEntry(id);
    return resolved ? resolved.record : null;
  }

  public async listFiles(options: ListFilesOptions = {}): Promise<FileRecord[]> {
    const normalizedFolder = normalizeFolderPath(options.folder);
    const items = await this.space.listAppJson<unknown>(this.appId, 'private');
    const reverse = options.reverse ?? true;

    let files: FileRecord[] = [];
    for (const item of items) {
      const parsed = FileRecordSchema.safeParse(item.data);
      if (parsed.success) {
        files.push(parsed.data);
      }
    }

    files.sort((a, b) => (reverse ? b.id.localeCompare(a.id) : a.id.localeCompare(b.id)));

    if (normalizedFolder) {
      files = files.filter((record) => record.folder === normalizedFolder);
    }
    if (options.limit !== undefined) {
      files = files.slice(0, options.limit);
    }
    return files;
  }

  public async deleteFile(id: string): Promise<void> {
    const resolved = await this.resolveFileEntry(id);
    await this.space.deleteAppRecord(
      this.appId,
      resolved ? resolved.storageKey : this.storageKeyForNewRecord(id),
    );
  }

  public subscribe(listener: (event: SpaceChangeEvent) => void): () => void {
    return this.space.store.subscribe(`/apps/${this.appId}`, listener);
  }
}
