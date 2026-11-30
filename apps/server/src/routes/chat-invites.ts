import crypto from 'node:crypto';

import { DropBoxEnvelopeSchema } from '@molecular/protocol';
import { PublishChatInviteRequestSchema } from '@molecular/shims';
import type { FastifyInstance } from 'fastify';

import type { AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb } from '../db/control-plane.js';
import { assertCoreHost, requireAuth, sendZodError } from './helpers.js';

const DEFAULT_CHAT_INVITE_TTL_SECONDS = 24 * 60 * 60; // 24 hours

function hashReplyToken(replyToken: string): string {
  return crypto.createHash('sha256').update(replyToken, 'utf8').digest('hex');
}

/**
 * Registers the zero-knowledge transient Chat Invite Handoff endpoints (Stage 6).
 * The server only stores SHA-256(replyToken) and an opaque HPKE ciphertext sealed
 * to the storefront visitor's ephemeral X25519 public key.
 */
export function registerChatInviteRoutes(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    authService: AuthService;
    now?: () => number;
  },
): void {
  const { config, controlDb, authService } = deps;
  const nowMs = deps.now ?? (() => Date.now());

  app.post(
    '/api/v1/chat-invites',
    {
      config: {
        rateLimit: {
          max: 30,
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = PublishChatInviteRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const { replyToken, spaceDid, encryptedInvite, ttlSeconds } = parsed.data;
      if (encryptedInvite.spaceDid !== spaceDid) {
        return reply.code(400).send({
          code: 'SPACE_DID_MISMATCH',
          message: 'encryptedInvite.spaceDid must match spaceDid.',
        });
      }

      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Active Space not found for this account.',
        });
      }

      const currentMs = nowMs();
      const nowIso = new Date(currentMs).toISOString();
      const expiresAt = new Date(
        currentMs + (ttlSeconds ?? DEFAULT_CHAT_INVITE_TTL_SECONDS) * 1000,
      ).toISOString();

      controlDb.upsertChatInviteHandoff({
        tokenHash: hashReplyToken(replyToken),
        spaceDid,
        encryptedInviteJson: JSON.stringify(encryptedInvite),
        expiresAt,
        nowIso,
      });

      return reply.code(200).send({ ok: true, expiresAt });
    },
  );

  app.get<{ Params: { replyToken: string } }>(
    '/api/v1/chat-invites/:replyToken',
    {
      config: {
        rateLimit: {
          max: 60,
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;

      const rawToken = decodeURIComponent(req.params.replyToken || '');
      if (rawToken.length < 16 || rawToken.length > 128) {
        return reply.code(400).send({
          code: 'INVALID_REPLY_TOKEN',
          message: 'Reply token must be between 16 and 128 characters.',
        });
      }

      const nowIso = new Date(nowMs()).toISOString();
      const row = controlDb.findChatInviteHandoff(hashReplyToken(rawToken), nowIso);
      if (!row) {
        return reply.code(200).send({ status: 'pending' });
      }

      const encryptedInvite = DropBoxEnvelopeSchema.parse(JSON.parse(row.encrypted_invite_json));
      return reply.code(200).send({
        status: 'ready',
        encryptedInvite,
        expiresAt: row.expires_at,
      });
    },
  );
}
