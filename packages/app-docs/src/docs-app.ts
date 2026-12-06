import type { SpaceClient } from '@molecular/core';
import {
  AuthorRefSchema,
  fromBase64Url,
  isValidEd25519DidKey,
  type SpaceChangeEvent,
  toBase64Url,
} from '@molecular/protocol';
import * as Y from 'yjs';
import { z } from 'zod';

export const DEFAULT_DOCS_APP_ID = 'docs' as const;
export const DOC_RECORD_SCHEMA_URI = 'https://molecular.spec/apps/docs/page/v1';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export function normalizeDocFolderPath(raw?: string | null): string | undefined {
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

export function isReadmeDocTitle(title: string): boolean {
  const lower = title.trim().toLowerCase();
  return lower === 'readme' || lower === 'readme.md';
}

export function normalizeDocTags(tags?: readonly string[]): string[] {
  if (!tags || tags.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of tags) {
    const cleaned = raw.trim().replace(/^#+/, '').toLowerCase().slice(0, 40);
    if (cleaned.length > 0 && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
      if (out.length >= 20) break;
    }
  }
  return out;
}

export function normalizeDocFields(
  fields?: Readonly<Record<string, string>>,
): Record<string, string> {
  if (!fields) {
    return {};
  }
  const out: Record<string, string> = {};
  let count = 0;
  for (const [rawKey, rawVal] of Object.entries(fields)) {
    const key = rawKey.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '-').slice(0, 40);
    const val = rawVal.trim().slice(0, 200);
    if (key.length > 0 && val.length > 0) {
      out[key] = val;
      count += 1;
      if (count >= 20) break;
    }
  }
  return out;
}

/**
 * Linear-time extractor for `[[Page Title]]` wiki links inside Markdown text.
 * Returns unique trimmed link targets in order of first appearance.
 */
export function extractWikiLinks(markdown: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  let i = 0;
  const len = markdown.length;

  while (i < len - 3) {
    if (markdown[i] === '[' && markdown[i + 1] === '[') {
      const closeIdx = markdown.indexOf(']]', i + 2);
      if (closeIdx === -1) {
        break;
      }
      const rawTarget = markdown.slice(i + 2, closeIdx);
      if (!rawTarget.includes('\n') && !rawTarget.includes('[')) {
        const target = rawTarget.split('|')[0]?.trim() ?? '';
        const key = target.toLowerCase();
        if (target.length > 0 && target.length <= 160 && !seen.has(key)) {
          seen.add(key);
          out.push(target);
        }
      }
      i = closeIdx + 2;
    } else {
      i += 1;
    }
  }
  return out;
}

/**
 * Finds all docs whose Markdown body contains a `[[WikiLink]]` to `targetTitle`
 * (case-insensitive title match, excluding self).
 */
export function findBacklinks(
  docs: readonly DocRecord[],
  targetTitle: string,
  excludeDocId?: string,
): DocRecord[] {
  const needle = targetTitle.trim().toLowerCase();
  if (!needle) {
    return [];
  }
  const matches: DocRecord[] = [];
  for (const doc of docs) {
    if (excludeDocId && doc.id === excludeDocId) {
      continue;
    }
    const links = extractWikiLinks(doc.body);
    if (links.some((link) => link.toLowerCase() === needle)) {
      matches.push(doc);
    }
  }
  return matches;
}

/**
 * Creates an initial Yjs document update containing `initialBody`.
 */
export function encodeInitialYjsBody(initialBody: string): string {
  const ydoc = new Y.Doc();
  try {
    if (initialBody.length > 0) {
      ydoc.getText('body').insert(0, initialBody);
    }
    return toBase64Url(Y.encodeStateAsUpdate(ydoc));
  } finally {
    ydoc.destroy();
  }
}

/**
 * Losslessly merges two Yjs state updates and returns both the merged base64url
 * state and the resulting plain-text Markdown projection.
 * Corrupt/unparseable Yjs blobs are safely ignored so one bad update never crashes editing.
 */
export function mergeYjsStates(
  stateABase64: string | undefined,
  stateBBase64: string | undefined,
  fallbackBody?: string,
): { body: string; yjsStateBase64: string } {
  const ydoc = new Y.Doc();
  try {
    let appliedAny = false;
    if (stateABase64) {
      try {
        Y.applyUpdate(ydoc, fromBase64Url(stateABase64));
        appliedAny = true;
      } catch {
        // Corrupt existing Yjs state; fall back to plain-text body if provided
      }
    }
    if (!appliedAny && fallbackBody && fallbackBody.length > 0) {
      ydoc.getText('body').insert(0, fallbackBody);
    }
    if (stateBBase64) {
      try {
        Y.applyUpdate(ydoc, fromBase64Url(stateBBase64));
      } catch {
        // Ignore corrupt incoming Yjs state update
      }
    }
    const body = ydoc.getText('body').toString();
    const yjsStateBase64 = toBase64Url(Y.encodeStateAsUpdate(ydoc));
    return { body, yjsStateBase64 };
  } finally {
    ydoc.destroy();
  }
}

export const DocCreateInputSchema = z.object({
  title: z.string().trim().min(1).max(160),
  folder: z.string().trim().max(200).optional(),
  body: z.string().max(100_000).default(''),
  tags: z.array(z.string()).max(20).optional(),
  fields: z.record(z.string(), z.string()).optional(),
  attachedFileIds: z.array(z.string().min(1).max(120)).max(20).optional(),
  pinned: z.boolean().optional(),
  authorLabel: z.string().trim().min(1).max(80).optional(),
  author: AuthorRefSchema.optional(),
});
export type DocCreateInput = z.infer<typeof DocCreateInputSchema>;

export const DocUpdateInputSchema = z.object({
  title: z.string().trim().min(1).max(160).optional(),
  folder: z.string().trim().max(200).optional(),
  body: z.string().max(100_000).optional(),
  yjsStateBase64: z.string().min(1).optional(),
  tags: z.array(z.string()).max(20).optional(),
  fields: z.record(z.string(), z.string()).optional(),
  attachedFileIds: z.array(z.string().min(1).max(120)).max(20).optional(),
  pinned: z.boolean().optional(),
  updatedByLabel: z.string().trim().min(1).max(80).optional(),
  updatedByAuthor: AuthorRefSchema.optional(),
});
export type DocUpdateInput = z.infer<typeof DocUpdateInputSchema>;

export const DocRecordSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1).max(160),
  folder: z.string().min(1).max(200).optional(),
  body: z.string(),
  yjsStateBase64: z.string().min(1),
  tags: z.array(z.string()).default([]),
  fields: z.record(z.string(), z.string()).default({}),
  attachedFileIds: z.array(z.string()).default([]),
  pinned: z.boolean().default(false),
  authorDid: DidKeySchema,
  authorLabel: z.string().optional(),
  author: AuthorRefSchema.optional(),
  updatedByDid: DidKeySchema,
  updatedByLabel: z.string().optional(),
  updatedByAuthor: AuthorRefSchema.optional(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type DocRecord = z.infer<typeof DocRecordSchema>;

export interface DocsAppOptions {
  space: SpaceClient;
  appId?: string;
  /**
   * When true, newly created docs are written under `/apps/<appId>/by/<authorDid>/<docId>`
   * to satisfy `ownOnlyApps` UCAN scopes (ADR-014 Stage 18b).
   */
  authorScoped?: boolean;
}

export interface ListDocsOptions {
  folder?: string;
  tag?: string;
  search?: string;
}

function createSortableDocId(timestampMs: number): string {
  const paddedTs = String(timestampMs).padStart(15, '0');
  const suffix = globalThis.crypto.randomUUID().slice(0, 8);
  return `${paddedTs}-${suffix}`;
}

/**
 * Collaborative Space Docs & Wiki backed by Willow encrypted storage + Yjs CRDT snapshots.
 *
 * Every doc stores a compacted Yjs state update alongside its plain Markdown projection
 * so offline concurrent edits merge losslessly on save while search & backlinks remain instant.
 */
export class DocsApp {
  private readonly space: SpaceClient;
  private readonly appId: string;
  private readonly authorScoped: boolean;

  constructor(options: DocsAppOptions) {
    this.space = options.space;
    this.appId = options.appId ?? DEFAULT_DOCS_APP_ID;
    this.authorScoped = options.authorScoped ?? false;
  }

  private storageKeyForNewRecord(id: string): string {
    return this.authorScoped ? `by/${this.space.actor.did}/${id}` : id;
  }

  private async resolveDocEntry(
    id: string,
  ): Promise<{ storageKey: string; record: DocRecord } | null> {
    const ownKey = `by/${this.space.actor.did}/${id}`;
    const candidateKeys = this.authorScoped ? [ownKey, id] : [id, ownKey];
    for (const key of candidateKeys) {
      const raw = await this.space.getAppJson<unknown>(this.appId, key, 'private');
      if (raw) {
        const parsed = DocRecordSchema.safeParse(raw);
        if (parsed.success) {
          return { storageKey: key, record: parsed.data };
        }
      }
    }
    const items = await this.space.listAppJson<unknown>(this.appId, 'private');
    for (const item of items) {
      const parsed = DocRecordSchema.safeParse(item.data);
      if (parsed.success && parsed.data.id === id) {
        return { storageKey: item.id, record: parsed.data };
      }
    }
    return null;
  }

  public async createDoc(input: DocCreateInput, nowMs: number = Date.now()): Promise<DocRecord> {
    const parsed = DocCreateInputSchema.parse(input);
    const id = createSortableDocId(nowMs);
    const iso = new Date(nowMs).toISOString();
    const yjsStateBase64 = encodeInitialYjsBody(parsed.body);
    const folder = normalizeDocFolderPath(parsed.folder);

    const record: DocRecord = DocRecordSchema.parse({
      id,
      title: parsed.title,
      ...(folder ? { folder } : {}),
      body: parsed.body,
      yjsStateBase64,
      tags: normalizeDocTags(parsed.tags),
      fields: normalizeDocFields(parsed.fields),
      attachedFileIds: parsed.attachedFileIds ?? [],
      pinned: parsed.pinned ?? false,
      authorDid: this.space.actor.did,
      ...(parsed.authorLabel ? { authorLabel: parsed.authorLabel } : {}),
      ...(parsed.author ? { author: parsed.author } : {}),
      updatedByDid: this.space.actor.did,
      ...(parsed.authorLabel ? { updatedByLabel: parsed.authorLabel } : {}),
      ...(parsed.author ? { updatedByAuthor: parsed.author } : {}),
      createdAt: iso,
      updatedAt: iso,
    });

    await this.space.putAppJson(
      this.appId,
      this.storageKeyForNewRecord(record.id),
      record,
      'private',
    );
    return record;
  }

  public async getDoc(id: string): Promise<DocRecord | null> {
    const resolved = await this.resolveDocEntry(id);
    return resolved ? resolved.record : null;
  }

  public async updateDoc(
    id: string,
    input: DocUpdateInput,
    nowMs: number = Date.now(),
  ): Promise<DocRecord> {
    const resolved = await this.resolveDocEntry(id);
    if (!resolved) {
      throw new Error(`Document "${id}" not found.`);
    }
    const existing = resolved.record;
    const parsed = DocUpdateInputSchema.parse(input);

    let nextBody = existing.body;
    let nextYjsStateBase64 = existing.yjsStateBase64;

    if (parsed.yjsStateBase64) {
      // Lossless CRDT merge with any concurrent update already stored in Willow
      const merged = mergeYjsStates(
        existing.yjsStateBase64,
        parsed.yjsStateBase64,
        existing.body,
      );
      nextBody = merged.body;
      nextYjsStateBase64 = merged.yjsStateBase64;
    } else if (parsed.body !== undefined && parsed.body !== existing.body) {
      // Apply plain-text update onto the existing Y.Doc so history remains coherent
      const ydoc = new Y.Doc();
      try {
        try {
          Y.applyUpdate(ydoc, fromBase64Url(existing.yjsStateBase64));
        } catch {
          // Existing Yjs blob is corrupt; seed cleanly from plain-text body
          if (existing.body.length > 0) {
            ydoc.getText('body').insert(0, existing.body);
          }
        }
        const ytext = ydoc.getText('body');
        applyMinimalTextDiff(ytext, parsed.body);
        nextBody = ytext.toString();
        nextYjsStateBase64 = toBase64Url(Y.encodeStateAsUpdate(ydoc));
      } finally {
        ydoc.destroy();
      }
    }

    const nextFolder =
      parsed.folder !== undefined ? normalizeDocFolderPath(parsed.folder) : existing.folder;

    const updated: DocRecord = DocRecordSchema.parse({
      ...existing,
      title: parsed.title ?? existing.title,
      ...(nextFolder ? { folder: nextFolder } : { folder: undefined }),
      body: nextBody,
      yjsStateBase64: nextYjsStateBase64,
      tags: parsed.tags !== undefined ? normalizeDocTags(parsed.tags) : existing.tags,
      fields: parsed.fields !== undefined ? normalizeDocFields(parsed.fields) : existing.fields,
      attachedFileIds: parsed.attachedFileIds ?? existing.attachedFileIds,
      pinned: parsed.pinned ?? existing.pinned,
      updatedByDid: this.space.actor.did,
      ...(parsed.updatedByLabel
        ? { updatedByLabel: parsed.updatedByLabel }
        : existing.updatedByLabel
          ? { updatedByLabel: existing.updatedByLabel }
          : {}),
      ...(parsed.updatedByAuthor
        ? { updatedByAuthor: parsed.updatedByAuthor }
        : existing.updatedByAuthor
          ? { updatedByAuthor: existing.updatedByAuthor }
          : {}),
      updatedAt: new Date(nowMs).toISOString(),
    });

    await this.space.putAppJson(this.appId, resolved.storageKey, updated, 'private');
    return updated;
  }

  public async listDocs(options: ListDocsOptions = {}): Promise<DocRecord[]> {
    const items = await this.space.listAppJson<unknown>(this.appId, 'private');
    let docs: DocRecord[] = [];
    for (const item of items) {
      const parsed = DocRecordSchema.safeParse(item.data);
      if (parsed.success) {
        docs.push(parsed.data);
      }
    }

    if (options.folder) {
      const normalizedFolder = normalizeDocFolderPath(options.folder);
      if (normalizedFolder) {
        docs = docs.filter((d) => d.folder === normalizedFolder);
      }
    }

    if (options.tag) {
      const targetTag = options.tag.trim().replace(/^#+/, '').toLowerCase();
      docs = docs.filter((d) => d.tags.includes(targetTag));
    }

    if (options.search?.trim()) {
      const q = options.search.trim().toLowerCase();
      docs = docs.filter(
        (d) =>
          d.title.toLowerCase().includes(q) ||
          d.body.toLowerCase().includes(q) ||
          d.tags.some((t) => t.includes(q)) ||
          Object.entries(d.fields).some(
            ([k, v]) => k.includes(q) || v.toLowerCase().includes(q),
          ),
      );
    }

    // Pinned pages first, then most recently updated
    docs.sort((a, b) => {
      if (a.pinned !== b.pinned) {
        return a.pinned ? -1 : 1;
      }
      return b.updatedAt.localeCompare(a.updatedAt);
    });

    return docs;
  }

  public async deleteDoc(id: string): Promise<void> {
    const resolved = await this.resolveDocEntry(id);
    await this.space.deleteAppRecord(
      this.appId,
      resolved ? resolved.storageKey : this.storageKeyForNewRecord(id),
    );
  }

  public subscribe(listener: (event: SpaceChangeEvent) => void): () => void {
    return this.space.store.subscribe(`/apps/${this.appId}`, listener);
  }
}

/**
 * Computes a minimal common-prefix / common-suffix diff between current Y.Text
 * and `nextText`, applying at most one delete + one insert inside a Yjs transaction.
 * Preserves concurrent edits from other peers outside the changed range.
 */
export function applyMinimalTextDiff(
  ytext: Y.Text,
  nextText: string,
  origin: unknown = 'local',
): boolean {
  const prevText = ytext.toString();
  if (prevText === nextText) {
    return false;
  }

  let start = 0;
  const minLen = Math.min(prevText.length, nextText.length);
  while (start < minLen && prevText.charCodeAt(start) === nextText.charCodeAt(start)) {
    start += 1;
  }

  let prevEnd = prevText.length;
  let nextEnd = nextText.length;
  while (
    prevEnd > start &&
    nextEnd > start &&
    prevText.charCodeAt(prevEnd - 1) === nextText.charCodeAt(nextEnd - 1)
  ) {
    prevEnd -= 1;
    nextEnd -= 1;
  }

  const deleteCount = prevEnd - start;
  const insertText = nextText.slice(start, nextEnd);

  const doc = ytext.doc;
  const apply = () => {
    if (deleteCount > 0) {
      ytext.delete(start, deleteCount);
    }
    if (insertText.length > 0) {
      ytext.insert(start, insertText);
    }
  };

  if (doc) {
    doc.transact(apply, origin);
  } else {
    apply();
  }
  return true;
}
