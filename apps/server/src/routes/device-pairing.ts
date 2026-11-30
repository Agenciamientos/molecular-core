import crypto from 'node:crypto';

import { DropBoxEnvelopeSchema } from '@molecular/protocol';
import { PublishDevicePairingRequestSchema } from '@molecular/shims';
import type { FastifyInstance } from 'fastify';

import type { AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb } from '../db/control-plane.js';
import { assertCoreHost, requireAuth, sendZodError } from './helpers.js';

const DEFAULT_PAIRING_TTL_SECONDS = 300; // 5 minutes max

function hashPairingToken(pairingToken: string): string {
  return crypto.createHash('sha256').update(pairingToken, 'utf8').digest('hex');
}

/**
 * Registers the zero-knowledge single-use Multi-Device Pairing Handoff endpoints (Stage 6.4a).
 * The server only stores SHA-256(pairingToken) and an opaque HPKE+PIN ciphertext for up to 5 minutes,
 * and atomically deletes it on the first successful read.
 */
export function registerDevicePairingRoutes(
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
    '/api/v1/device-pairing',
    {
      config: {
        rateLimit: {
          max: 15,
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = PublishDevicePairingRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const { pairingToken, spaceDid, encryptedBundle, ttlSeconds } = parsed.data;
      if (encryptedBundle.spaceDid !== spaceDid) {
        return reply.code(400).send({
          code: 'SPACE_DID_MISMATCH',
          message: 'encryptedBundle.spaceDid must match spaceDid.',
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
      const boundedTtl = Math.min(ttlSeconds ?? DEFAULT_PAIRING_TTL_SECONDS, DEFAULT_PAIRING_TTL_SECONDS);
      const expiresAt = new Date(currentMs + boundedTtl * 1000).toISOString();

      controlDb.upsertDevicePairingHandoff({
        tokenHash: hashPairingToken(pairingToken),
        spaceDid,
        encryptedBundleJson: JSON.stringify(encryptedBundle),
        expiresAt,
        nowIso,
      });

      return reply.code(200).send({ ok: true, expiresAt });
    },
  );

  app.get<{ Params: { pairingToken: string } }>(
    '/api/v1/device-pairing/:pairingToken',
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

      const rawToken = decodeURIComponent(req.params.pairingToken || '');
      if (rawToken.length < 16 || rawToken.length > 128) {
        return reply.code(400).send({
          code: 'INVALID_PAIRING_TOKEN',
          message: 'Pairing token must be between 16 and 128 characters.',
        });
      }

      const nowIso = new Date(nowMs()).toISOString();
      const row = controlDb.consumeDevicePairingHandoff(hashPairingToken(rawToken), nowIso);
      if (!row) {
        return reply.code(200).send({ status: 'pending' });
      }

      const encryptedBundle = DropBoxEnvelopeSchema.parse(JSON.parse(row.encrypted_bundle_json));
      return reply.code(200).send({
        status: 'ready',
        encryptedBundle,
        expiresAt: row.expires_at,
      });
    },
  );
}
