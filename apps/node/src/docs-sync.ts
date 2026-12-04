import crypto from 'node:crypto';
import type fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

import type { DocRecord, DocsApp } from '@molecular/app-docs';

import type { FolderSyncMode } from './config.js';
import { assertRealPathInsideRoot } from './fs-safety.js';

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

function disambiguateRelativePath(rel: string, docId: string): string {
  const ext = path.extname(rel);
  const base = ext ? rel.slice(0, -ext.length) : rel;
  const suffix = docId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 8) || 'dup';
  return `${base} (${suffix})${ext}`;
}

export function buildDocPathMap(docs: ReadonlyArray<Pick<DocRecord, 'id' | 'folder' | 'title'>>): Map<string, string> {
  const byDocId = new Map<string, string>();
  const usedPaths = new Map<string, string>();
  for (const doc of docs) {
    let rel = docRecordToRelativePath(doc);
    const owner = usedPaths.get(rel);
    if (owner && owner !== doc.id) {
      rel = disambiguateRelativePath(rel, doc.id);
    }
    usedPaths.set(rel, doc.id);
    byDocId.set(doc.id, rel);
  }
  return byDocId;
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

  private async resolveSafePath(relativePath: string): Promise<string> {
    const fullPath = path.resolve(this.folderPath, relativePath);
    await assertRealPathInsideRoot(this.folderPath, fullPath);
    return fullPath;
  }

  /**
   * Pulls remote DocsApp records to the local folder (skipping unchanged hashes
   * for echo prevention, enforcing `quotaBytes`, and removing remotely deleted
   * docs in `two-way` / `receive-only` modes).
   */
  public async syncRemoteToLocal(): Promise<{
    written: string[];
    removed: string[];
    skippedQuota: string[];
  }> {
    await fs.mkdir(this.folderPath, { recursive: true });
    const docs = await this.docsApp.listDocs();
    const pathByDocId = buildDocPathMap(docs);
    const remoteDocIds = new Set(docs.map((d) => d.id));
    const written: string[] = [];
    const removed: string[] = [];
    const skippedQuota: string[] = [];
    let totalBytes = 0;

    // Remove local copies of docs deleted remotely (except in protected mode)
    for (const [rel, entry] of [...this.tracked.entries()]) {
      if (remoteDocIds.has(entry.docId)) {
        continue;
      }
      this.tracked.delete(rel);
      if (this.syncMode !== 'protected') {
        try {
          const fullPath = await this.resolveSafePath(rel);
          await this.backupLocalFileIfDifferent(rel, fullPath, entry.contentHash);
          await fs.chmod(fullPath, 0o644).catch(() => {});
          await fs.unlink(fullPath).catch(() => {});
          removed.push(rel);
        } catch {
          // Ignore path/unlink errors during remote-delete cleanup
        }
      }
    }

    for (const doc of docs) {
      const rel = pathByDocId.get(doc.id) ?? docRecordToRelativePath(doc);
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

      const fullPath = await this.resolveSafePath(rel);
      await fs.mkdir(path.dirname(fullPath), { recursive: true });

      await this.backupLocalFileIfDifferent(rel, fullPath, hash);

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

    return { written, removed, skippedQuota };
  }

  /**
   * Scans the local docs folder for new, edited, or (in two-way mode) deleted
   * `.md`/`.txt` files, publishing updates via DocsApp while enforcing `quotaBytes`.
   */
  public async scanLocalFolder(): Promise<{
    created: string[];
    updated: string[];
    deleted: string[];
    skippedQuota: string[];
  }> {
    const created: string[] = [];
    const updated: string[] = [];
    const deleted: string[] = [];
    const skippedQuota: string[] = [];
    if (this.syncMode === 'receive-only') {
      return { created, updated, deleted, skippedQuota };
    }

    await fs.mkdir(this.folderPath, { recursive: true });
    const files = await walkTextFilesRecursive(this.folderPath);
    const onDisk = new Set(files);
    const remoteDocs = await this.docsApp.listDocs();
    const pathByDocId = buildDocPathMap(remoteDocs);
    const remoteByPath = new Map<string, DocRecord>();
    let remoteTotalBytes = 0;
    for (const d of remoteDocs) {
      remoteByPath.set(pathByDocId.get(d.id) ?? docRecordToRelativePath(d), d);
      remoteTotalBytes += Buffer.byteLength(d.body, 'utf8');
    }

    for (const rel of files) {
      const fullPath = await this.resolveSafePath(rel);
      const body = await fs.readFile(fullPath, 'utf8');
      const bodyBytes = Buffer.byteLength(body, 'utf8');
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

      const prevRemoteBytes = existing
        ? Buffer.byteLength(remoteByPath.get(rel)?.body ?? '', 'utf8')
        : 0;
      const projectedBytes = remoteTotalBytes - prevRemoteBytes + bodyBytes;
      if (projectedBytes > this.quotaBytes) {
        skippedQuota.push(rel);
        continue;
      }

      if (existing) {
        const rec = await this.docsApp.updateDoc(existing.docId, {
          body,
          updatedByLabel: this.deviceLabel,
        });
        remoteTotalBytes = projectedBytes;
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
        remoteTotalBytes = projectedBytes;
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

    // Detect locally deleted tracked docs
    for (const [rel, entry] of [...this.tracked.entries()]) {
      if (onDisk.has(rel)) {
        continue;
      }
      if (this.syncMode === 'two-way') {
        await this.docsApp.deleteDoc(entry.docId);
        this.tracked.delete(rel);
        deleted.push(rel);
      } else {
        this.tracked.delete(rel);
      }
    }

    return { created, updated, deleted, skippedQuota };
  }

  private async backupLocalFileIfDifferent(
    relativePath: string,
    fullPath: string,
    incomingHash: string,
  ): Promise<void> {
    let existingBody: string;
    try {
      existingBody = await fs.readFile(fullPath, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        return;
      }
      throw err;
    }

    if (sha256Text(existingBody) === incomingHash) {
      return;
    }

    const backupRoot = path.join(this.folderPath, '.molecular-doc-backups');
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupPath = path.join(backupRoot, `${relativePath}.${stamp}.bak`);
    await assertRealPathInsideRoot(this.folderPath, backupPath);
    await fs.mkdir(path.dirname(backupPath), { recursive: true });
    await fs.writeFile(backupPath, existingBody, 'utf8');

    // Keep at most 5 backups per relativePath
    const backupDir = path.dirname(backupPath);
    const basePrefix = `${path.basename(relativePath)}.`;
    const entries = await fs.readdir(backupDir).catch(() => [] as string[]);
    const matching = entries
      .filter((name) => name.startsWith(basePrefix) && name.endsWith('.bak'))
      .sort()
      .reverse();
    for (const old of matching.slice(5)) {
      await fs.unlink(path.join(backupDir, old)).catch(() => {});
    }
  }
}
