import { DEFAULT_FILES_APP_ID } from '@molecular/app-files';
import type { SpaceClient } from '@molecular/core';
import { isValidEd25519DidKey } from '@molecular/protocol';
import { z } from 'zod';

export const FILE_LOCK_KEY_PREFIX = 'lock:';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const FileLockRecordSchema = z.object({
  kind: z.literal('molecular.file-lock.v1'),
  fileId: z.string().min(1),
  relativePath: z.string().min(1),
  holderDid: DidKeySchema,
  deviceLabel: z.string().min(1).max(120),
  acquiredAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
});
export type FileLockRecord = z.infer<typeof FileLockRecordSchema>;

export interface FileLockManagerOptions {
  space: SpaceClient;
  deviceLabel: string;
  appId?: string;
  defaultTtlSeconds?: number;
}

/**
 * Advisory cross-node file checkout leases stored encrypted in Willow under
 * `/apps/files/lock:<fileId>`.
 *
 * Online nodes observe active locks and block concurrent unlock/edit/delete
 * attempts until the holder commits/re-locks or the lease TTL expires.
 * Stewards can pass `force: true` to break stale locks from offline/lost devices.
 */
export class FileLockManager {
  private readonly space: SpaceClient;
  private readonly deviceLabel: string;
  private readonly appId: string;
  private readonly defaultTtlSeconds: number;

  constructor(options: FileLockManagerOptions) {
    this.space = options.space;
    this.deviceLabel = options.deviceLabel;
    this.appId = options.appId ?? DEFAULT_FILES_APP_ID;
    this.defaultTtlSeconds = options.defaultTtlSeconds ?? 3_600;
  }

  public get actorDid(): string {
    return this.space.actor.did;
  }

  private lockKey(fileId: string): string {
    return `${FILE_LOCK_KEY_PREFIX}${fileId}`;
  }

  public isLockActive(lock: FileLockRecord, nowMs = Date.now()): boolean {
    return new Date(lock.expiresAt).getTime() > nowMs;
  }

  public async getActiveLock(fileId: string, nowMs = Date.now()): Promise<FileLockRecord | null> {
    const raw = await this.space.getAppJson<unknown>(this.appId, this.lockKey(fileId), 'private');
    if (!raw) {
      return null;
    }
    const parsed = FileLockRecordSchema.safeParse(raw);
    if (!parsed.success) {
      return null;
    }
    return this.isLockActive(parsed.data, nowMs) ? parsed.data : null;
  }

  public async listActiveLocks(nowMs = Date.now()): Promise<FileLockRecord[]> {
    const items = await this.space.listAppJson<unknown>(this.appId, 'private');
    const active: FileLockRecord[] = [];
    for (const item of items) {
      const parsed = FileLockRecordSchema.safeParse(item.data);
      if (parsed.success && this.isLockActive(parsed.data, nowMs)) {
        active.push(parsed.data);
      }
    }
    active.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
    return active;
  }

  public async acquireLock(options: {
    fileId: string;
    relativePath: string;
    ttlSeconds?: number;
    force?: boolean;
    nowMs?: number;
  }): Promise<FileLockRecord> {
    const nowMs = options.nowMs ?? Date.now();
    const existing = await this.getActiveLock(options.fileId, nowMs);
    if (existing && existing.holderDid !== this.space.actor.did && !options.force) {
      throw new Error(
        `File "${options.relativePath}" is locked by "${existing.deviceLabel}" (${existing.holderDid}) until ${existing.expiresAt}.`,
      );
    }

    const ttlSec = Math.max(60, options.ttlSeconds ?? this.defaultTtlSeconds);
    const record: FileLockRecord = FileLockRecordSchema.parse({
      kind: 'molecular.file-lock.v1',
      fileId: options.fileId,
      relativePath: options.relativePath,
      holderDid: this.space.actor.did,
      deviceLabel: this.deviceLabel,
      acquiredAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlSec * 1_000).toISOString(),
    });

    await this.space.putAppJson(this.appId, this.lockKey(options.fileId), record, 'private');
    return record;
  }

  public async releaseLock(fileId: string, options: { force?: boolean; nowMs?: number } = {}): Promise<void> {
    const nowMs = options.nowMs ?? Date.now();
    const existing = await this.getActiveLock(fileId, nowMs);
    if (existing && existing.holderDid !== this.space.actor.did && !options.force) {
      throw new Error(
        `Cannot release lock held by "${existing.deviceLabel}" (${existing.holderDid}) without --force.`,
      );
    }
    await this.space.deleteAppRecord(this.appId, this.lockKey(fileId));
  }
}
