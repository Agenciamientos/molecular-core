import type { SpaceClient } from '@molecular/core';
import {
  AuthorRefSchema,
  isValidEd25519DidKey,
  SafeHttpsUrlSchema,
  type SpaceChangeEvent,
} from '@molecular/protocol';
import { z } from 'zod';

export const DEFAULT_FEED_APP_ID = 'feed' as const;
export const FEED_POST_SCHEMA_URI = 'https://molecular.spec/apps/feed/post/v1';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const FeedPostImageSchema = z.object({
  url: SafeHttpsUrlSchema,
  alt: z.string().trim().min(1).max(200).optional(),
});
export type FeedPostImage = z.infer<typeof FeedPostImageSchema>;

export const FeedPostInputSchema = z.object({
  title: z.string().trim().min(1).max(160).optional(),
  text: z.string().trim().min(1).max(12_000),
  replyToId: z.string().min(1).max(120).optional(),
  tags: z.array(z.string().trim().min(1).max(40)).max(10).optional(),
  authorLabel: z.string().trim().min(1).max(80).optional(),
  author: AuthorRefSchema.optional(),
  images: z.array(FeedPostImageSchema).max(4).optional(),
});
export type FeedPostInput = z.infer<typeof FeedPostInputSchema>;

export const FeedPostRecordSchema = z.object({
  id: z.string().min(1),
  authorDid: DidKeySchema,
  authorLabel: z.string().optional(),
  author: AuthorRefSchema.optional(),
  title: z.string().min(1).max(160).optional(),
  text: z.string().min(1),
  replyToId: z.string().optional(),
  tags: z.array(z.string()).default([]),
  images: z.array(FeedPostImageSchema).max(4).default([]),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime().optional(),
});
export type FeedPostRecord = z.infer<typeof FeedPostRecordSchema>;

export interface FeedAppOptions {
  space: SpaceClient;
  /** Supports multiple channels per Space (e.g. "feed-general", "feed-announcements"). */
  appId?: string;
  /** 'private' = encrypted group chat; 'public-read' = open announcement board / microblog. */
  mode: 'private' | 'public-read';
}

export interface ListFeedOptions {
  limit?: number;
  reverse?: boolean;
  tag?: string;
  replyToId?: string;
}

function createSortablePostId(timestampMs: number): string {
  const paddedTs = String(timestampMs).padStart(15, '0');
  const suffix = globalThis.crypto.randomUUID().slice(0, 8);
  return `${paddedTs}-${suffix}`;
}

/**
 * Generic group chat and public message feed app backed by Molecular Spaces.
 * Works identically for encrypted group channels ('private') and public streams ('public-read').
 */
export class FeedApp {
  private readonly space: SpaceClient;
  private readonly appId: string;
  private readonly mode: 'private' | 'public-read';

  constructor(options: FeedAppOptions) {
    this.space = options.space;
    this.appId = options.appId ?? DEFAULT_FEED_APP_ID;
    this.mode = options.mode;
  }

  public async post(
    input: FeedPostInput,
    nowMs: number = Date.now(),
  ): Promise<FeedPostRecord> {
    const validated = FeedPostInputSchema.parse(input);
    if (this.mode === 'private' && validated.images && validated.images.length > 0) {
      throw new Error(
        'Public CDN images cannot be attached to private encrypted feed channels.',
      );
    }

    const id = createSortablePostId(nowMs);
    const record: FeedPostRecord = FeedPostRecordSchema.parse({
      id,
      authorDid: this.space.actor.did,
      ...(validated.authorLabel ? { authorLabel: validated.authorLabel } : {}),
      ...(validated.author ? { author: validated.author } : {}),
      ...(validated.title ? { title: validated.title } : {}),
      text: validated.text,
      ...(validated.replyToId ? { replyToId: validated.replyToId } : {}),
      tags: validated.tags ?? [],
      images: validated.images ?? [],
      createdAt: new Date(nowMs).toISOString(),
    });

    await this.space.putAppJson(this.appId, record.id, record, this.mode);
    return record;
  }

  public async updatePost(
    id: string,
    input: FeedPostInput,
    nowMs: number = Date.now(),
  ): Promise<FeedPostRecord> {
    const existing = await this.getPost(id);
    if (!existing) {
      throw new Error(`Feed post "${id}" not found.`);
    }

    const validated = FeedPostInputSchema.parse(input);
    if (this.mode === 'private' && validated.images && validated.images.length > 0) {
      throw new Error(
        'Public CDN images cannot be attached to private encrypted feed channels.',
      );
    }

    const updated: FeedPostRecord = FeedPostRecordSchema.parse({
      id: existing.id,
      authorDid: existing.authorDid,
      ...(validated.authorLabel
        ? { authorLabel: validated.authorLabel }
        : existing.authorLabel
          ? { authorLabel: existing.authorLabel }
          : {}),
      ...(validated.author
        ? { author: validated.author }
        : existing.author
          ? { author: existing.author }
          : {}),
      ...(validated.title ? { title: validated.title } : {}),
      text: validated.text,
      ...(existing.replyToId ? { replyToId: existing.replyToId } : {}),
      tags: validated.tags ?? [],
      images: validated.images ?? [],
      createdAt: existing.createdAt,
      updatedAt: new Date(nowMs).toISOString(),
    });

    await this.space.putAppJson(this.appId, updated.id, updated, this.mode);
    return updated;
  }

  public async getPost(id: string): Promise<FeedPostRecord | null> {
    const raw = await this.space.getAppJson<unknown>(this.appId, id, this.mode);
    if (!raw) {
      return null;
    }
    return FeedPostRecordSchema.parse(raw);
  }

  public async listPosts(options?: ListFeedOptions): Promise<FeedPostRecord[]> {
    const items = await this.space.listAppJson<unknown>(this.appId, this.mode);
    let posts = items
      .map((item) => FeedPostRecordSchema.parse(item.data))
      .sort((a, b) => (options?.reverse ? b.id.localeCompare(a.id) : a.id.localeCompare(b.id)));

    if (options?.tag) {
      const tag = options.tag;
      posts = posts.filter((p) => p.tags.includes(tag));
    }
    if (options?.replyToId) {
      const replyToId = options.replyToId;
      posts = posts.filter((p) => p.replyToId === replyToId);
    }
    if (options?.limit !== undefined) {
      posts = posts.slice(0, options.limit);
    }

    return posts;
  }

  public async deletePost(id: string): Promise<void> {
    await this.space.deleteAppRecord(this.appId, id);
  }

  public async pruneFeed(): Promise<{ reclaimedBytes: number }> {
    return this.space.pruneApp(this.appId);
  }

  public subscribe(listener: (event: SpaceChangeEvent) => void): () => void {
    return this.space.store.subscribe(`/apps/${this.appId}`, listener);
  }
}
