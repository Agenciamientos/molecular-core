import {
  type CapabilityToken,
  openDropBoxEnvelope,
  sealDropBoxEnvelope,
} from '@molecular/protocol';

import type { ShimHttpClient } from '../http/client.js';
import {
  type ChatInvitePayload,
  ChatInvitePayloadSchema,
  PollChatInviteResponseSchema,
  PublishChatInviteResponseSchema,
} from '../wire/schemas.js';

export const CHAT_INVITE_SCHEMA_URI = 'https://molecular.spec/apps/chat/invite/v1';

export interface HttpChatInviteShimOptions {
  http: ShimHttpClient;
}

/**
 * Blind HPKE handoff adapter for gated Drop-Box -> Live Chat invitations (Stage 6).
 * The server only sees SHA-256(replyToken) and an opaque HPKE ciphertext sealed to guestX25519PubKey.
 */
export class HttpChatInviteShim {
  private readonly http: ShimHttpClient;

  constructor(options: HttpChatInviteShimOptions) {
    this.http = options.http;
  }

  /**
   * Seals a Conversation Space capability invite to the visitor's ephemeral X25519 public key
   * and publishes it under the visitor's one-time `replyToken`.
   */
  public async publishInvite(options: {
    replyToken: string;
    spaceDid: string;
    businessName: string;
    capability: CapabilityToken;
    guestX25519PublicKey: Uint8Array;
    senderDid: string;
    ttlSeconds?: number;
  }): Promise<{ ok: true; expiresAt: string }> {
    const payloadBody: ChatInvitePayload = ChatInvitePayloadSchema.parse({
      spaceDid: options.spaceDid,
      businessName: options.businessName,
      capability: options.capability,
      createdAt: new Date().toISOString(),
    });

    const encryptedInvite = await sealDropBoxEnvelope({
      spaceDid: options.spaceDid,
      recipientX25519PublicKey: options.guestX25519PublicKey,
      payload: {
        appId: 'chat',
        schema: CHAT_INVITE_SCHEMA_URI,
        senderDid: options.senderDid,
        body: payloadBody,
      },
    });

    return this.http.requestJson(
      'POST',
      '/api/v1/chat-invites',
      PublishChatInviteResponseSchema,
      {
        body: {
          replyToken: options.replyToken,
          spaceDid: options.spaceDid,
          encryptedInvite,
          ...(options.ttlSeconds ? { ttlSeconds: options.ttlSeconds } : {}),
        },
      },
    );
  }

  /**
   * Polls the transient handoff buffer for `replyToken` and, when ready, HPKE-decrypts
   * the Conversation Space invite using the guest's local X25519 private key.
   */
  public async pollInvite(options: {
    replyToken: string;
    guestX25519PrivateKey: Uint8Array;
  }): Promise<{ status: 'pending' } | { status: 'ready'; invite: ChatInvitePayload; expiresAt: string }> {
    const res = await this.http.requestJson(
      'GET',
      `/api/v1/chat-invites/${encodeURIComponent(options.replyToken)}`,
      PollChatInviteResponseSchema,
      { authenticated: false },
    );
    if (res.status === 'pending') {
      return { status: 'pending' };
    }

    const opened = await openDropBoxEnvelope({
      envelope: res.encryptedInvite,
      expectedSpaceDid: res.encryptedInvite.spaceDid,
      recipientX25519PrivateKey: options.guestX25519PrivateKey,
    });
    if (opened.appId !== 'chat' || opened.schema !== CHAT_INVITE_SCHEMA_URI) {
      throw new Error('Unexpected chat invite payload schema.');
    }
    const invite = ChatInvitePayloadSchema.parse(opened.body);
    if (invite.spaceDid !== res.encryptedInvite.spaceDid) {
      throw new Error('Chat invite spaceDid mismatch.');
    }
    return {
      status: 'ready',
      invite,
      expiresAt: res.expiresAt,
    };
  }
}
