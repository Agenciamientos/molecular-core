import {
  AuthChallengeRequestSchema,
  AuthVerifyRequestSchema,
  CustodyMagicLinkRequestSchema,
  CustodySaveVaultRequestSchema,
  CustodyVerifyRequestSchema,
} from '@molecular/shims';
import type { FastifyInstance } from 'fastify';

import { type AuthService, type Mailer, MemoryMailer } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb } from '../db/control-plane.js';
import { assertCoreHost, requireAuth, sendZodError } from './helpers.js';

export function registerAuthRoutes(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    authService: AuthService;
    mailer?: Mailer;
  },
): void {
  const { config, controlDb, authService, mailer } = deps;

  app.post(
    '/api/v1/auth/challenge',
    { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;

      const parsed = AuthChallengeRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const challenge = authService.issueChallenge(parsed.data.authDid);
      return reply.code(200).send(challenge);
    },
  );

  app.post(
    '/api/v1/auth/verify',
    { config: { rateLimit: { max: 30, timeWindow: '1 minute' } } },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;

      const parsed = AuthVerifyRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const result = authService.verifyChallenge(parsed.data);
      if (!result.ok) {
        return reply.code(result.status).send({
          code: result.code,
          message: result.message,
        });
      }

      return reply.code(200).send({
        token: result.token,
        accountId: result.accountId,
        authDid: result.authDid,
        mode: result.mode,
        expiresAt: result.expiresAt,
      });
    },
  );

  app.post('/api/v1/auth/logout', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    controlDb.deleteSession(auth.tokenHash);
    return reply.code(200).send({ ok: true });
  });

  // --- Optional Custodial / Recovery Shim Routes ---

  app.post(
    '/api/v1/custody/magic-link',
    { config: { rateLimit: { max: 8, timeWindow: '1 minute' } } },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;

      const parsed = CustodyMagicLinkRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const acceptLang =
        typeof req.headers['accept-language'] === 'string'
          ? req.headers['accept-language']
          : undefined;
      const res = await authService.requestMagicLink(parsed.data.email, {
        locale: parsed.data.locale ?? acceptLang,
      });
      return reply.code(200).send(res);
    },
  );

  app.post(
    '/api/v1/custody/verify',
    { config: { rateLimit: { max: 15, timeWindow: '1 minute' } } },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;

      const parsed = CustodyVerifyRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const result = authService.verifyMagicLink(parsed.data);
      if (!result.ok) {
        return reply.code(result.status).send({
          code: result.code,
          message: result.message,
        });
      }

      return reply.code(200).send({
        token: result.token,
        accountId: result.accountId,
        authDid: result.authDid,
        custodialDid: result.custodialDid,
        expiresAt: result.expiresAt,
        ...(result.mnemonic ? { mnemonic: result.mnemonic } : {}),
        ...(result.pinWrappedVault ? { pinWrappedVault: result.pinWrappedVault } : {}),
      });
    },
  );

  app.post('/api/v1/custody/vault', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const parsed = CustodySaveVaultRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      sendZodError(reply, parsed.error);
      return;
    }

    try {
      const result = authService.saveRecoveryVault(auth.account.id, parsed.data);
      return reply.code(200).send(result);
    } catch (err) {
      return reply.code(400).send({
        code: 'VAULT_ERROR',
        message: err instanceof Error ? err.message : 'Unable to save recovery vault.',
      });
    }
  });

  app.post('/api/v1/custody/revoke', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const result = authService.revokeCustody(auth.account.id);
    return reply.code(200).send(result);
  });

  if (config.enableDevHelpers && mailer instanceof MemoryMailer) {
    app.get<{ Querystring: { email?: string } }>('/api/v1/dev/last-magic-link', async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const email = req.query.email?.trim().toLowerCase();
      const match = [...mailer.sent]
        .reverse()
        .find((m) => (!email ? true : m.email === email));
      if (!match) {
        return reply.code(404).send({
          code: 'NO_DEV_MAGIC_LINK',
          message: 'No magic link has been sent in this dev session.',
        });
      }
      return reply.code(200).send(match);
    });
  }
}
