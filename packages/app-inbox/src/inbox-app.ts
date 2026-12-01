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

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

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

export const InboxMessageRecordSchema = z.object({
  id: z.string().min(1),
  threadId: z.string().min(1),
  inReplyTo: z.string().optional(),
  senderDid: DidKeySchema.nullable(),
  senderName: z.string().optional(),
  author: AuthorRefSchema.optional(),
  replyTo: InboxReplyToSchema.optional(),
  subject: z.string().min(1),
  body: z.string().min(1),
  read: z.boolean(),
  archived: z.boolean(),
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

export interface ListInboxOptions {
  includeArchived?: boolean;
  unreadOnly?: boolean;
  threadId?: string;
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

  public async getMessage(id: string): Promise<InboxMessageRecord | null> {
    const raw = await this.space.getAppJson<unknown>(this.appId, id, 'private');
    if (!raw) {
      return null;
    }
    return InboxMessageRecordSchema.parse(raw);
  }

  public async listMessages(options?: ListInboxOptions): Promise<InboxMessageRecord[]> {
    const items = await this.space.listAppJson<unknown>(this.appId, 'private');
    let messages = items.map((item) => InboxMessageRecordSchema.parse(item.data));

    if (!options?.includeArchived) {
      messages = messages.filter((m) => !m.archived);
    }
    if (options?.unreadOnly) {
      messages = messages.filter((m) => !m.read);
    }
    if (options?.threadId) {
      messages = messages.filter((m) => m.threadId === options.threadId);
    }

    return messages.sort((a, b) => b.receivedAt.localeCompare(a.receivedAt));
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
   * Permanently deletes all archived messages to reclaim Space storage quota.
   */
  public async purgeArchived(): Promise<{ deletedCount: number; reclaimedBytes: number }> {
    const before = await this.space.store.getStorageMetrics();
    const all = await this.listMessages({ includeArchived: true });
    const archived = all.filter((m) => m.archived);

    for (const msg of archived) {
      await this.space.deleteAppRecord(this.appId, msg.id);
    }

    const after = await this.space.store.getStorageMetrics();
    return {
      deletedCount: archived.length,
      reclaimedBytes: Math.max(0, before.logicalBytes - after.logicalBytes),
    };
  }
}
