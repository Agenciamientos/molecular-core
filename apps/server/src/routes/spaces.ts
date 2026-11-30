import crypto from 'node:crypto';

import { PruneRequestSchema, RegisterSpaceRequestSchema } from '@molecular/shims';
import type { FastifyInstance } from 'fastify';

import type { AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb, SpaceRow } from '../db/control-plane.js';
import type { SpaceStoreManager } from '../storage/space-store-manager.js';
import { assertCoreHost, requireAuth, sendZodError } from './helpers.js';

const LOWERCASE_LETTERS = 'abcdefghijklmnopqrstuvwxyz';

function randomThreeLetterSuffix(): string {
  let out = '';
  for (let i = 0; i < 3; i++) {
    out += LOWERCASE_LETTERS[crypto.randomInt(0, LOWERCASE_LETTERS.length)]!;
  }
  return out;
}

function allocateFreeHandle(baseSubdomain: string, controlDb: ControlPlaneDb): string {
  const trimmedBase = baseSubdomain.slice(0, 40).replace(/-+$/, '') || 'space';
  for (let attempt = 0; attempt < 12; attempt++) {
    const candidate = `${trimmedBase}-${randomThreeLetterSuffix()}`;
    if (
      !RESERVED_SUBDOMAINS.has(candidate) &&
      !controlDb.isBlocked('subdomain', candidate) &&
      !controlDb.findSpaceBySubdomain(candidate)
    ) {
      return candidate;
    }
  }
  throw new Error('Unable to allocate a unique free handle; please try another name.');
}

const RESERVED_SUBDOMAINS = new Set([
  'www',
  'app',
  'api',
  'sync',
  'cdn',
  'admin',
  'mail',
  'smtp',
  'static',
  'assets',
  'status',
  'docs',
  'help',
  'support',
]);

function serializeSpace(row: SpaceRow) {
  return {
    spaceDid: row.space_did,
    accountId: row.account_id,
    subdomain: row.subdomain,
    customDomain: row.custom_domain,
    nvmeUsedBytes: row.nvme_used_bytes,
    s3UsedBytes: row.s3_used_bytes,
    status: row.status,
    createdAt: row.created_at,
  };
}

export function registerSpaceRoutes(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    authService: AuthService;
    spaceStoreManager: SpaceStoreManager;
  },
): void {
  const { config, controlDb, authService, spaceStoreManager } = deps;

  app.get('/api/v1/account/quota', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const quota = controlDb.getAccountQuota(auth.account.id);
    if (!quota) {
      return reply.code(404).send({ code: 'ACCOUNT_NOT_FOUND', message: 'Account not found.' });
    }
    return reply.code(200).send(quota);
  });

  app.get('/api/v1/spaces', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const spaces = controlDb.listSpacesByAccount(auth.account.id).map(serializeSpace);
    return reply.code(200).send({ spaces });
  });

  app.post('/api/v1/spaces', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const parsed = RegisterSpaceRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      sendZodError(reply, parsed.error);
      return;
    }

    const { spaceDid, subdomain } = parsed.data;

    if (controlDb.isBlocked('space_did', spaceDid)) {
      return reply.code(403).send({
        code: 'SPACE_BLOCKED',
        message: 'This Space identifier is blocked on this host.',
      });
    }

    const existingSpace = controlDb.findSpaceByDid(spaceDid);
    if (existingSpace) {
      if (existingSpace.account_id !== auth.account.id) {
        return reply.code(409).send({
          code: 'SPACE_ALREADY_REGISTERED',
          message: 'Space is already registered to another account.',
        });
      }
      return reply.code(200).send(serializeSpace(existingSpace));
    }

    let resolvedSubdomain: string | null = null;
    if (subdomain) {
      if (RESERVED_SUBDOMAINS.has(subdomain) || controlDb.isBlocked('subdomain', subdomain)) {
        return reply.code(409).send({
          code: 'SUBDOMAIN_UNAVAILABLE',
          message: `Subdomain "${subdomain}" is reserved or unavailable.`,
        });
      }

      if (auth.account.plan_tier === 'free') {
        // Free accounts receive a random 3-letter suffix and pathed URL (`sites.<domain>/@handle-xyz`);
        // clean vanity handles & dedicated subdomains require Starter or Pro.
        resolvedSubdomain = allocateFreeHandle(subdomain, controlDb);
      } else {
        const existingSub = controlDb.findSpaceBySubdomain(subdomain);
        if (existingSub && existingSub.space_did !== spaceDid) {
          return reply.code(409).send({
            code: 'SUBDOMAIN_TAKEN',
            message: `Subdomain "${subdomain}" is already claimed.`,
          });
        }
        resolvedSubdomain = subdomain;
      }
    }

    const created = controlDb.registerSpace({
      spaceDid,
      accountId: auth.account.id,
      subdomain: resolvedSubdomain,
    });
    return reply.code(201).send(serializeSpace(created));
  });

  app.post<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/prune',
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = PruneRequestSchema.safeParse(req.body ?? {});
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

      const result = await spaceStoreManager.compactSpace(spaceDid, auth.account.id);
      return reply.code(200).send(result);
    },
  );
}
