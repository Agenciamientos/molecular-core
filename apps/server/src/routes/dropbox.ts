import crypto from 'node:crypto';

import {
  decodeEd25519DidKey,
  DropBoxEnvelopeSchema,
  fromBase64Url,
  MAX_DROPBOX_CIPHERTEXT_BYTES,
} from '@molecular/protocol';
import {
  buildDropBoxAckMessage,
  DropBoxAckRequestSchema,
  DropBoxSubmitRequestSchema,
  WebPushSubscriptionSchema,
} from '@molecular/shims';
import { ed25519 } from '@noble/curves/ed25519';
import type { FastifyInstance } from 'fastify';

import type { AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb } from '../db/control-plane.js';
import type { BotChallengeVerifier } from '../dropbox/bot-challenge.js';
import { dispatchDropBoxWakeAlerts, type PushSender } from '../dropbox/push.js';
import type { SpaceStoreManager } from '../storage/space-store-manager.js';
import { assertCoreHost, requireAuth, resolveHostContext, sendZodError } from './helpers.js';

const MAX_DROPBOX_REQUEST_BODY_BYTES = 24 * 1024;

export function registerDropBoxRoutes(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    authService: AuthService;
    spaceStoreManager: SpaceStoreManager;
    botChallengeVerifier: BotChallengeVerifier;
    pushSender: PushSender;
  },
): void {
  const { config, controlDb, authService, spaceStoreManager, botChallengeVerifier, pushSender } =
    deps;

  /**
   * Public, app-agnostic encrypted Drop-Box ingress (Spec 03 §2.4).
   * Accessible from storefront subdomains (same-origin WebView forms) or the core host.
   */
  app.post(
    '/api/dropbox',
    {
      bodyLimit: MAX_DROPBOX_REQUEST_BODY_BYTES,
      config: {
        rateLimit: {
          max: 15,
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      if (controlDb.isBlocked('ip', req.ip)) {
        return reply.code(403).send({
          code: 'IP_BLOCKED',
          message: 'Submissions from this IP address are blocked.',
        });
      }

      const parsed = DropBoxSubmitRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const { envelope, botChallenge } = parsed.data;

      let ciphertextBytes: Uint8Array;
      try {
        ciphertextBytes = fromBase64Url(envelope.ciphertext);
      } catch {
        return reply.code(400).send({
          code: 'INVALID_CIPHERTEXT',
          message: 'Drop-Box ciphertext is not valid base64url.',
        });
      }

      if (ciphertextBytes.byteLength > MAX_DROPBOX_CIPHERTEXT_BYTES) {
        return reply.code(413).send({
          code: 'ENVELOPE_TOO_LARGE',
          message: `Drop-Box ciphertext exceeds the ${MAX_DROPBOX_CIPHERTEXT_BYTES} byte limit.`,
        });
      }

      // If arriving on a storefront domain, ensure target spaceDid matches that storefront
      const hostCtx = resolveHostContext(req, config, controlDb);
      if (hostCtx.kind === 'storefront-subdomain') {
        const hostSpace = controlDb.findSpaceBySubdomain(hostCtx.subdomain);
        if (!hostSpace || hostSpace.space_did !== envelope.spaceDid) {
          return reply.code(403).send({
            code: 'SPACE_HOST_MISMATCH',
            message: 'Drop-Box envelope spaceDid does not match storefront subdomain.',
          });
        }
      } else if (hostCtx.kind === 'storefront-custom-domain') {
        if (hostCtx.space.space_did !== envelope.spaceDid) {
          return reply.code(403).send({
            code: 'SPACE_HOST_MISMATCH',
            message: 'Drop-Box envelope spaceDid does not match storefront domain.',
          });
        }
      } else if (hostCtx.kind === 'unknown') {
        return reply.code(404).send({
          code: 'UNKNOWN_HOST',
          message: 'Unrecognized host.',
        });
      }

      if (controlDb.isBlocked('space_did', envelope.spaceDid)) {
        return reply.code(404).send({
          code: 'SPACE_UNAVAILABLE',
          message: 'Target Space is unavailable.',
        });
      }

      const space = controlDb.findSpaceByDid(envelope.spaceDid);
      if (!space || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Target Space is not registered or is inactive.',
        });
      }

      // Verify bot challenge BEFORE buffering
      const challengeCheck = await botChallengeVerifier.verify({
        spaceDid: envelope.spaceDid,
        remoteIp: req.ip,
        challenge: botChallenge,
      });
      if (!challengeCheck.ok) {
        return reply.code(403).send({
          code: 'BOT_CHALLENGE_FAILED',
          message: challengeCheck.reason ?? 'Bot challenge verification failed.',
        });
      }

      const pendingCount = controlDb.countPendingDropBox(envelope.spaceDid);
      if (pendingCount >= config.maxPendingDropBoxPerSpace) {
        return reply.code(429).send({
          code: 'DROPBOX_FULL',
          message: 'Target Space Drop-Box buffer is temporarily full.',
        });
      }

      const id = `dbx_${crypto.randomUUID()}`;
      const now = Date.now();
      const receivedAt = new Date(now).toISOString();
      const expiresAt = new Date(now + config.dropboxTtlDays * 24 * 60 * 60 * 1000).toISOString();
      const envelopeJson = JSON.stringify(envelope);

      controlDb.insertDropBoxItem({
        id,
        spaceDid: envelope.spaceDid,
        envelopeJson,
        sizeBytes: Buffer.byteLength(envelopeJson, 'utf8'),
        receivedAt,
        expiresAt,
      });

      // Content-free VAPID Web Push wake alert (non-blocking error handling)
      await dispatchDropBoxWakeAlerts(controlDb, pushSender, envelope.spaceDid).catch(() => {});

      return reply.code(202).send({ id, receivedAt, expiresAt });
    },
  );

  app.get('/api/v1/push/vapid-public-key', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    return reply.code(200).send({
      publicKey: pushSender.publicKey,
      enabled: pushSender.enabled,
    });
  });

  app.get<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/dropbox',
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Space not found for this account.',
        });
      }

      const rows = controlDb.listPendingDropBox(spaceDid);
      const items = rows.map((row) => ({
        id: row.id,
        envelope: DropBoxEnvelopeSchema.parse(JSON.parse(row.envelope_json)),
        receivedAt: row.received_at,
      }));

      return reply.code(200).send({ items });
    },
  );

  app.delete<{ Params: { spaceDid: string; itemId: string } }>(
    '/api/v1/spaces/:spaceDid/dropbox/:itemId',
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = DropBoxAckRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const itemId = decodeURIComponent(req.params.itemId);

      // Verify Ed25519 ACK signature BEFORE deleting buffer state
      let sigBytes: Uint8Array;
      let pubKeyBytes: Uint8Array;
      try {
        sigBytes = fromBase64Url(parsed.data.signature);
        pubKeyBytes = decodeEd25519DidKey(parsed.data.signerDid);
      } catch {
        return reply.code(401).send({
          code: 'INVALID_ACK_SIGNATURE',
          message: 'Malformed Drop-Box ACK signature or signerDid.',
        });
      }

      const ackMessage = buildDropBoxAckMessage(spaceDid, itemId);
      if (sigBytes.length !== 64 || !ed25519.verify(sigBytes, ackMessage, pubKeyBytes)) {
        return reply.code(401).send({
          code: 'INVALID_ACK_SIGNATURE',
          message: 'Drop-Box ACK Ed25519 signature verification failed.',
        });
      }

      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Space not found for this account.',
        });
      }

      // If Control Log has been synced to the blind seeder, also require signer to be an active member
      const controlState = await spaceStoreManager.loadMaterializedControlState(spaceDid);
      if (controlState) {
        if (
          !controlState.members.has(parsed.data.signerDid) ||
          controlState.revokedDids.has(parsed.data.signerDid)
        ) {
          return reply.code(403).send({
            code: 'UNAUTHORIZED_ACK_SIGNER',
            message: 'ACK signer is not an active authorized member of this Space.',
          });
        }
      }

      const deleted = controlDb.deleteDropBoxItem(spaceDid, itemId);
      if (!deleted) {
        return reply.code(404).send({
          code: 'DROPBOX_ITEM_NOT_FOUND',
          message: 'Drop-Box item not found or already acknowledged.',
        });
      }

      return reply.code(200).send({ ok: true });
    },
  );

  app.post<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/push-subscriptions',
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = WebPushSubscriptionSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Space not found for this account.',
        });
      }

      controlDb.upsertPushSubscription({
        spaceDid,
        endpoint: parsed.data.endpoint,
        p256dh: parsed.data.keys.p256dh,
        auth: parsed.data.keys.auth,
      });

      return reply.code(200).send({ ok: true });
    },
  );
}
