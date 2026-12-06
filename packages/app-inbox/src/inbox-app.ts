import type { SpaceClient } from '@molecular/core';
import {
  AuthorRefSchema,
  type DropBoxEnvelope,
  type DropBoxInnerPayload,
  isValidEd25519DidKey,
  sealDropBoxEnvelope,
} from '@molecular/protocol';
import { z } from 'zod';

export const INBOX_APP_ID = 'inbox' as const;
export const INBOX_MESSAGE_SCHEMA_URI = 'https://molecular.spec/apps/inbox/message/v1';
export const INBOX_SETTINGS_RECORD_ID = '_settings' as const;

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const InboxSettingsSchema = z.object({
  approvedSenders: z.array(DidKeySchema).default([]),
  blockedSenders: z.array(DidKeySchema).default([]),
  autoPurgeArchivedDays: z.number().int().min(1).max(3650).nullable().default(null),
});
export type InboxSettings = z.infer<typeof InboxSettingsSchema>;

export const DEFAULT_INBOX_SETTINGS: InboxSettings = {
  approvedSenders: [],
  blockedSenders: [],
  autoPurgeArchivedDays: null,
};

export const InboxReplyToSchema = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('molecular'),
    spaceDid: DidKeySchema,
    dropboxPubKey: z.string().min(1),
  }),
  z.object({
    kind: z.literal('external'),
    contact: z.string().trim().min(1).max(200),
  }),
]);
export type InboxReplyTo = z.infer<typeof InboxReplyToSchema>;

export const InboxMessageBodySchema = z.object({
  subject: z.string().trim().min(1).max(200),
  body: z.string().trim().min(1).max(10_000),
  threadId: z.string().min(1).max(120).optional(),
  inReplyTo: z.string().min(1).max(120).optional(),
  senderName: z.string().trim().min(1).max(120).optional(),
  author: AuthorRefSchema.optional(),
});
export type InboxMessageBody = z.infer<typeof InboxMessageBodySchema>;

export const InboxMessageDirectionSchema = z.enum(['inbound', 'outbound']);
export type InboxMessageDirection = z.infer<typeof InboxMessageDirectionSchema>;

export const InboxMessageRecordSchema = z.object({
  id: z.string().min(1),
  threadId: z.string().min(1),
  inReplyTo: z.string().optional(),
  direction: InboxMessageDirectionSchema.default('inbound'),
  senderDid: DidKeySchema.nullable(),
  senderName: z.string().optional(),
  author: AuthorRefSchema.optional(),
  recipientSpaceDid: DidKeySchema.optional(),
  recipientName: z.string().trim().min(1).max(120).optional(),
  replyTo: InboxReplyToSchema.optional(),
  subject: z.string().min(1),
  body: z.string().min(1),
  read: z.boolean(),
  archived: z.boolean(),
  pinned: z.boolean().default(false),
  receivedAt: z.string().datetime(),
});
export type InboxMessageRecord = z.infer<typeof InboxMessageRecordSchema>;

export interface ComposeInboxEnvelopeParams {
  recipientSpaceDid: string;
  recipientDropboxPubKey: Uint8Array;
  senderDid?: string | null;
  replyTo?: InboxReplyTo;
  message: InboxMessageBody;
  submittedAt?: string;
}

export interface RecordSentInboxMessageParams {
  recipientSpaceDid: string;
  recipientDropboxPubKey?: string;
  recipientName?: string;
  senderDid?: string | null;
  message: InboxMessageBody;
  sentAt?: string;
}

export interface ListInboxOptions {
  includeArchived?: boolean;
  unreadOnly?: boolean;
  threadId?: string;
  direction?: InboxMessageDirection;
}

export function createInboxThreadId(): string {
  return `thread-${Date.now()}-${globalThis.crypto.randomUUID().slice(0, 8)}`;
}

function createMessageId(): string {
  return `mail-${Date.now()}-${globalThis.crypto.randomUUID().slice(0, 8)}`;
}

/**
 * Generic encrypted async mail & inbox app backed by Molecular's HPKE Drop-Box
 * and private Space storage.
 */
export class InboxApp {
  private readonly space: SpaceClient;
  private readonly appId: string;

  constructor(space: SpaceClient, appId: string = INBOX_APP_ID) {
    this.space = space;
    this.appId = appId;
  }

  /**
   * Composes and HPKE-seals an encrypted mail envelope addressed to any Molecular Space.
   */
  public static async composeEnvelope(
    params: ComposeInboxEnvelopeParams,
  ): Promise<DropBoxEnvelope> {
    const validatedMessage = InboxMessageBodySchema.parse(params.message);
    const validatedReplyTo = params.replyTo ? InboxReplyToSchema.parse(params.replyTo) : undefined;

    return sealDropBoxEnvelope({
      spaceDid: params.recipientSpaceDid,
      recipientX25519PublicKey: params.recipientDropboxPubKey,
      submittedAt: params.submittedAt,
      payload: {
        appId: INBOX_APP_ID,
        schema: INBOX_MESSAGE_SCHEMA_URI,
        senderDid: params.senderDid ?? null,
        ...(validatedReplyTo ? { replyTo: validatedReplyTo } : {}),
        body: validatedMessage,
      },
    });
  }

  public async ingestEnvelope(
    envelope: DropBoxEnvelope,
    receivedAt: string = new Date().toISOString(),
  ): Promise<InboxMessageRecord> {
    const payload = await this.space.openDropBox(envelope);
    return this.ingestPayload(payload, receivedAt);
  }

  public async ingestPayload(
    payload: DropBoxInnerPayload,
    receivedAt: string = new Date().toISOString(),
  ): Promise<InboxMessageRecord> {
    if (payload.appId !== this.appId) {
      throw new Error(`Expected appId "${this.appId}", received "${payload.appId}".`);
    }

    const body = InboxMessageBodySchema.parse(payload.body);
    const replyTo = payload.replyTo ? InboxReplyToSchema.parse(payload.replyTo) : undefined;
    const id = createMessageId();

    const record: InboxMessageRecord = InboxMessageRecordSchema.parse({
      id,
      threadId: body.threadId ?? id,
      ...(body.inReplyTo ? { inReplyTo: body.inReplyTo } : {}),
      direction: 'inbound',
      senderDid: payload.senderDid,
      ...(body.senderName ? { senderName: body.senderName } : {}),
      ...(body.author ? { author: body.author } : {}),
      ...(replyTo ? { replyTo } : {}),
      subject: body.subject,
      body: body.body,
      read: false,
      archived: false,
      receivedAt,
    });

    await this.space.putAppJson(this.appId, record.id, record, 'private');
    return record;
  }

  /**
   * Stores a local outbound copy of a sent encrypted message in private Space storage.
   */
  public async recordSentMessage(
    params: RecordSentInboxMessageParams,
  ): Promise<InboxMessageRecord> {
    const body = InboxMessageBodySchema.parse(params.message);
    const id = createMessageId();
    const sentAt = params.sentAt ?? new Date().toISOString();
    const trimmedRecipientName = params.recipientName?.trim();
    const replyTo: InboxReplyTo | undefined = params.recipientDropboxPubKey
      ? InboxReplyToSchema.parse({
          kind: 'molecular',
          spaceDid: params.recipientSpaceDid,
          dropboxPubKey: params.recipientDropboxPubKey,
        })
      : undefined;

    const record: InboxMessageRecord = InboxMessageRecordSchema.parse({
      id,
      threadId: body.threadId ?? id,
      ...(body.inReplyTo ? { inReplyTo: body.inReplyTo } : {}),
      direction: 'outbound',
      senderDid: params.senderDid ?? null,
      ...(body.senderName ? { senderName: body.senderName } : {}),
      ...(body.author ? { author: body.author } : {}),
      recipientSpaceDid: params.recipientSpaceDid,
      ...(trimmedRecipientName ? { recipientName: trimmedRecipientName } : {}),
      ...(replyTo ? { replyTo } : {}),
      subject: body.subject,
      body: body.body,
      read: true,
      archived: false,
      receivedAt: sentAt,
    });

    await this.space.putAppJson(this.appId, record.id, record, 'private');
    return record;
  }

  public async getMessage(id: string): Promise<InboxMessageRecord | null> {
    if (id === INBOX_SETTINGS_RECORD_ID) {
      return null;
    }
    const raw = await this.space.getAppJson<unknown>(this.appId, id, 'private');
    if (!raw) {
      return null;
    }
    const parsed = InboxMessageRecordSchema.safeParse(raw);
    return parsed.success ? parsed.data : null;
  }

  public async listMessages(options?: ListInboxOptions): Promise<InboxMessageRecord[]> {
    const items = await this.space.listAppJson<unknown>(this.appId, 'private');
    let messages: InboxMessageRecord[] = [];
    for (const item of items) {
      if (item.id === INBOX_SETTINGS_RECORD_ID) {
        continue;
      }
      const parsed = InboxMessageRecordSchema.safeParse(item.data);
      if (parsed.success) {
        messages.push(parsed.data);
      }
    }

    if (!options?.includeArchived) {
      messages = messages.filter((m) => !m.archived);
    }
    if (options?.unreadOnly) {
      messages = messages.filter((m) => !m.read);
    }
    if (options?.threadId) {
      messages = messages.filter((m) => m.threadId === options.threadId);
    }
    if (options?.direction) {
      messages = messages.filter((m) => m.direction === options.direction);
    }

    return messages.sort((a, b) => b.receivedAt.localeCompare(a.receivedAt));
  }

  public async getSettings(): Promise<InboxSettings> {
    const raw = await this.space.getAppJson<unknown>(
      this.appId,
      INBOX_SETTINGS_RECORD_ID,
      'private',
    );
    if (!raw) {
      return {
        approvedSenders: [],
        blockedSenders: [],
        autoPurgeArchivedDays: null,
      };
    }
    const parsed = InboxSettingsSchema.safeParse(raw);
    if (!parsed.success) {
      return {
        approvedSenders: [],
        blockedSenders: [],
        autoPurgeArchivedDays: null,
      };
    }
    return parsed.data;
  }

  public async updateSettings(partial: Partial<InboxSettings>): Promise<InboxSettings> {
    const current = await this.getSettings();
    const next = InboxSettingsSchema.parse({
      ...current,
      ...partial,
      approvedSenders: Array.from(new Set(partial.approvedSenders ?? current.approvedSenders)),
      blockedSenders: Array.from(new Set(partial.blockedSenders ?? current.blockedSenders)),
    });
    await this.space.putAppJson(this.appId, INBOX_SETTINGS_RECORD_ID, next, 'private');
    return next;
  }

  public async approveSender(senderDid: string): Promise<InboxSettings> {
    const validDid = DidKeySchema.parse(senderDid);
    const current = await this.getSettings();
    return this.updateSettings({
      approvedSenders: Array.from(new Set([...current.approvedSenders, validDid])),
      blockedSenders: current.blockedSenders.filter((d) => d !== validDid),
    });
  }

  public async blockSender(senderDid: string): Promise<InboxSettings> {
    const validDid = DidKeySchema.parse(senderDid);
    const current = await this.getSettings();
    return this.updateSettings({
      blockedSenders: Array.from(new Set([...current.blockedSenders, validDid])),
      approvedSenders: current.approvedSenders.filter((d) => d !== validDid),
    });
  }

  public async unblockSender(senderDid: string): Promise<InboxSettings> {
    const validDid = DidKeySchema.parse(senderDid);
    const current = await this.getSettings();
    return this.updateSettings({
      blockedSenders: current.blockedSenders.filter((d) => d !== validDid),
    });
  }

  public async isSenderBlocked(senderDid: string | null | undefined): Promise<boolean> {
    if (!senderDid) {
      return false;
    }
    const settings = await this.getSettings();
    return settings.blockedSenders.includes(senderDid);
  }

  public async markRead(id: string, read = true): Promise<InboxMessageRecord> {
    const existing = await this.getMessage(id);
    if (!existing) {
      throw new Error(`Inbox message "${id}" not found.`);
    }
    const updated: InboxMessageRecord = { ...existing, read };
    await this.space.putAppJson(this.appId, id, updated, 'private');
    return updated;
  }

  public async pinMessage(id: string, pinned = true): Promise<InboxMessageRecord> {
    const existing = await this.getMessage(id);
    if (!existing) {
      throw new Error(`Inbox message "${id}" not found.`);
    }
    const updated: InboxMessageRecord = { ...existing, pinned };
    await this.space.putAppJson(this.appId, id, updated, 'private');
    return updated;
  }

  public async archive(id: string, archived = true): Promise<InboxMessageRecord> {
    const existing = await this.getMessage(id);
    if (!existing) {
      throw new Error(`Inbox message "${id}" not found.`);
    }
    const updated: InboxMessageRecord = { ...existing, archived };
    await this.space.putAppJson(this.appId, id, updated, 'private');
    return updated;
  }

  public async deleteMessage(id: string): Promise<void> {
    await this.space.deleteAppRecord(this.appId, id);
  }

  /**
   * Permanently deletes all archived, unpinned messages to reclaim Space storage quota.
   */
  public async purgeArchived(): Promise<{ deletedCount: number; reclaimedBytes: number }> {
    const before = await this.space.store.getStorageMetrics();
    const all = await this.listMessages({ includeArchived: true });
    const archived = all.filter((m) => m.archived && !m.pinned);

    for (const msg of archived) {
      await this.space.deleteAppRecord(this.appId, msg.id);
    }

    const after = await this.space.store.getStorageMetrics();
    return {
      deletedCount: archived.length,
      reclaimedBytes: Math.max(0, before.logicalBytes - after.logicalBytes),
    };
  }

  /**
   * Purges archived, unpinned messages older than `autoPurgeArchivedDays` when configured.
   */
  public async applyRetentionPolicy(
    nowMs: number = Date.now(),
  ): Promise<{ deletedCount: number; reclaimedBytes: number }> {
    const settings = await this.getSettings();
    if (!settings.autoPurgeArchivedDays) {
      return { deletedCount: 0, reclaimedBytes: 0 };
    }
    const cutoffMs = nowMs - settings.autoPurgeArchivedDays * 24 * 60 * 60 * 1000;
    const all = await this.listMessages({ includeArchived: true });
    const expired = all.filter((m) => {
      if (!m.archived || m.pinned) return false;
      const ts = Date.parse(m.receivedAt);
      return Number.isFinite(ts) && ts < cutoffMs;
    });
    if (expired.length === 0) {
      return { deletedCount: 0, reclaimedBytes: 0 };
    }

    const before = await this.space.store.getStorageMetrics();
    for (const msg of expired) {
      await this.space.deleteAppRecord(this.appId, msg.id);
    }
    const after = await this.space.store.getStorageMetrics();
    return {
      deletedCount: expired.length,
      reclaimedBytes: Math.max(0, before.logicalBytes - after.logicalBytes),
    };
  }
}
