import crypto from 'node:crypto';
import type fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

import type { DocRecord, DocsApp } from '@molecular/app-docs';

import type { FolderSyncMode } from './config.js';

const ALLOWED_TEXT_EXTS = new Set(['.md', '.markdown', '.txt']);

export interface DocsSyncEngineOptions {
  folderPath: string;
  syncMode: FolderSyncMode;
  quotaBytes: number;
  deviceLabel: string;
  docsApp: DocsApp;
}

export interface TrackedDocEntry {
  docId: string;
  relativePath: string;
  contentHash: string;
  updatedAt: string;
}

function sha256Text(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

export function isAllowedDocExtension(filePath: string): boolean {
  return ALLOWED_TEXT_EXTS.has(path.extname(filePath).toLowerCase());
}

function sanitizeTitleForFilename(title: string): string {
  const cleaned = title
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[\\/:"*?<>|]+/g, '_')
    .trim();
  const base = cleaned || 'Untitled';
  const ext = path.extname(base).toLowerCase();
  return ALLOWED_TEXT_EXTS.has(ext) ? base : `${base}.md`;
}

export function docRecordToRelativePath(doc: Pick<DocRecord, 'folder' | 'title'>): string {
  const fileName = sanitizeTitleForFilename(doc.title);
  return doc.folder ? `${doc.folder}/${fileName}` : fileName;
}

export function relativePathToDocMeta(relativePath: string): { folder?: string; title: string } {
  const normalized = relativePath.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
  const idx = normalized.lastIndexOf('/');
  const folder = idx === -1 ? undefined : normalized.slice(0, idx);
  const rawName = idx === -1 ? normalized : normalized.slice(idx + 1);
  const ext = path.extname(rawName);
  const title = (ext ? rawName.slice(0, -ext.length) : rawName).trim() || rawName;
  return { ...(folder ? { folder } : {}), title };
}

async function walkTextFilesRecursive(rootDir: string, prefix = ''): Promise<string[]> {
  let entries: fsSync.Dirent[];
  try {
    entries = await fs.readdir(rootDir, { withFileTypes: true });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return [];
    }
    throw err;
  }

  const out: string[] = [];
  for (const entry of entries) {
    if (entry.name.startsWith('.') || entry.name.endsWith('.tmp')) {
      continue;
    }
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await walkTextFilesRecursive(full, rel)));
    } else if (entry.isFile() && isAllowedDocExtension(entry.name)) {
      out.push(rel);
    }
  }
  return out;
}

/**
 * Optional text/Markdown-only `@molecular/app-docs` folder sync engine (ADR-005).
 *
 * Uses a pragmatic last-write-wins model with SHA-256 content-hash echo/loop
 * prevention. Strictly ignores non-text/non-Markdown files.
 *
 * NOTE: Simultaneous live editing of the same document in both a local OS editor
 * and the browser is unsupported in v1; local saves overwrite remote body via
 * `DocsApp.updateDoc()` (minimal diff onto Yjs).
 */
export class DocsSyncEngine {
  public readonly folderPath: string;
  public readonly syncMode: FolderSyncMode;

  private readonly quotaBytes: number;
  private readonly deviceLabel: string;
  private readonly docsApp: DocsApp;
  private readonly tracked = new Map<string, TrackedDocEntry>();

  constructor(options: DocsSyncEngineOptions) {
    this.folderPath = path.resolve(options.folderPath);
    this.syncMode = options.syncMode;
    this.quotaBytes = options.quotaBytes;
    this.deviceLabel = options.deviceLabel;
    this.docsApp = options.docsApp;
  }

  public getTrackedDocs(): TrackedDocEntry[] {
    return [...this.tracked.values()];
  }

  private resolveSafePath(relativePath: string): string {
    const fullPath = path.resolve(this.folderPath, relativePath);
    if (fullPath !== this.folderPath && !fullPath.startsWith(`${this.folderPath}${path.sep}`)) {
      throw new Error(`Unsafe doc path "${relativePath}".`);
    }
    return fullPath;
  }

  /**
   * Pulls remote DocsApp records to the local folder (skipping unchanged hashes
   * for echo prevention, and enforcing `quotaBytes`).
   */
  public async syncRemoteToLocal(): Promise<{ written: string[]; skippedQuota: string[] }> {
    await fs.mkdir(this.folderPath, { recursive: true });
    const docs = await this.docsApp.listDocs();
    const written: string[] = [];
    const skippedQuota: string[] = [];
    let totalBytes = 0;

    for (const doc of docs) {
      const rel = docRecordToRelativePath(doc);
      const bodyBytes = Buffer.byteLength(doc.body, 'utf8');
      if (totalBytes + bodyBytes > this.quotaBytes) {
        skippedQuota.push(rel);
        continue;
      }
      totalBytes += bodyBytes;

      const hash = sha256Text(doc.body);
      const existing = this.tracked.get(rel);
      if (existing && existing.contentHash === hash && existing.docId === doc.id) {
        continue;
      }

      const fullPath = this.resolveSafePath(rel);
      await fs.mkdir(path.dirname(fullPath), { recursive: true });

      // Ensure writable before updating if previously protected
      await fs.chmod(fullPath, 0o644).catch(() => {});
      await fs.writeFile(fullPath, doc.body, 'utf8');
      if (this.syncMode === 'protected' || this.syncMode === 'receive-only') {
        await fs.chmod(fullPath, 0o444).catch(() => {});
      }

      this.tracked.set(rel, {
        docId: doc.id,
        relativePath: rel,
        contentHash: hash,
        updatedAt: doc.updatedAt,
      });
      written.push(rel);
    }

    return { written, skippedQuota };
  }

  /**
   * Scans the local docs folder for new or edited `.md`/`.txt` files whose
   * content hash differs from the last synced hash, publishing updates via DocsApp.
   */
  public async scanLocalFolder(): Promise<{ created: string[]; updated: string[] }> {
    const created: string[] = [];
    const updated: string[] = [];
    if (this.syncMode === 'receive-only') {
      return { created, updated };
    }

    await fs.mkdir(this.folderPath, { recursive: true });
    const files = await walkTextFilesRecursive(this.folderPath);
    const remoteDocs = await this.docsApp.listDocs();
    const remoteByPath = new Map<string, DocRecord>();
    for (const d of remoteDocs) {
      remoteByPath.set(docRecordToRelativePath(d), d);
    }

    for (const rel of files) {
      const fullPath = this.resolveSafePath(rel);
      const body = await fs.readFile(fullPath, 'utf8');
      const hash = sha256Text(body);
      const existing = this.tracked.get(rel);

      // Content-hash echo prevention: skip if identical to last synced state
      if (existing && existing.contentHash === hash) {
        continue;
      }

      // Adopt matching remote doc across restarts without duplicating or overwriting
      const matchingRemote = remoteByPath.get(rel);
      if (!existing && matchingRemote) {
        if (sha256Text(matchingRemote.body) === hash) {
          if (this.syncMode === 'protected') {
            await fs.chmod(fullPath, 0o444).catch(() => {});
          }
          this.tracked.set(rel, {
            docId: matchingRemote.id,
            relativePath: rel,
            contentHash: hash,
            updatedAt: matchingRemote.updatedAt,
          });
          continue;
        }
        // In protected mode, remote doc takes precedence over untracked file unless in two-way
        if (this.syncMode === 'protected') {
          continue;
        }
      }

      if (existing) {
        const rec = await this.docsApp.updateDoc(existing.docId, {
          body,
          updatedByLabel: this.deviceLabel,
        });
        if (this.syncMode === 'protected') {
          await fs.chmod(fullPath, 0o444).catch(() => {});
        }
        this.tracked.set(rel, {
          docId: rec.id,
          relativePath: rel,
          contentHash: hash,
          updatedAt: rec.updatedAt,
        });
        updated.push(rel);
      } else {
        const { folder, title } = relativePathToDocMeta(rel);
        const rec = await this.docsApp.createDoc({
          title,
          ...(folder ? { folder } : {}),
          body,
          authorLabel: this.deviceLabel,
        });
        if (this.syncMode === 'protected') {
          await fs.chmod(fullPath, 0o444).catch(() => {});
        }
        this.tracked.set(rel, {
          docId: rec.id,
          relativePath: rel,
          contentHash: hash,
          updatedAt: rec.updatedAt,
        });
        created.push(rel);
      }
    }

    return { created, updated };
  }
}
