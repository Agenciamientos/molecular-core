import { bytesToUtf8, type SiteDocument, SiteDocumentSchema } from '@molecular/protocol';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb, SpaceRow } from '../db/control-plane.js';
import type { HandleRegistrySigner } from '../handles/registry-signer.js';
import type { SpaceStoreManager } from '../storage/space-store-manager.js';
import { resolveHostContext } from './helpers.js';

function isLoopbackAddress(remoteAddress: string | undefined): boolean {
  if (!remoteAddress) {
    return false;
  }
  return (
    remoteAddress === '127.0.0.1' ||
    remoteAddress === '::1' ||
    remoteAddress === '::ffff:127.0.0.1'
  );
}

export function isCustomDomainActiveForSpace(
  space: SpaceRow,
  controlDb: ControlPlaneDb,
): boolean {
  if (
    space.status !== 'active' ||
    !space.custom_domain ||
    space.custom_domain_status !== 'verified'
  ) {
    return false;
  }
  if (controlDb.isBlocked('space_did', space.space_did)) {
    return false;
  }
  const account = controlDb.findAccountById(space.account_id);
  if (!account || account.status !== 'active' || account.plan_tier !== 'pro') {
    return false;
  }
  if (controlDb.isBlocked('account_id', account.id)) {
    return false;
  }
  return true;
}

export function isPaidSubdomainEligible(space: SpaceRow, controlDb: ControlPlaneDb): boolean {
  const account = controlDb.findAccountById(space.account_id);
  return Boolean(account && account.status === 'active' && account.plan_tier !== 'free');
}

export function resolveStorefrontSpace(
  req: FastifyRequest,
  config: ServerConfig,
  controlDb: ControlPlaneDb,
): { space: SpaceRow; hostname: string; viaSubdomain: boolean } | null {
  const ctx = resolveHostContext(req, config, controlDb);
  if (ctx.kind === 'storefront-subdomain') {
    if (controlDb.isBlocked('subdomain', ctx.subdomain)) {
      return null;
    }
    const space = controlDb.findSpaceBySubdomain(ctx.subdomain);
    if (!space) {
      return null;
    }
    return { space, hostname: ctx.hostname, viaSubdomain: true };
  }
  if (ctx.kind === 'storefront-custom-domain') {
    if (!isCustomDomainActiveForSpace(ctx.space, controlDb)) {
      return null;
    }
    return { space: ctx.space, hostname: ctx.hostname, viaSubdomain: false };
  }
  return null;
}

export function resolveSpaceRecordByHandleOrAlias(
  handle: string,
  controlDb: ControlPlaneDb,
): { space: SpaceRow; canonicalHandle: string; viaAlias: boolean } | null {
  const normalized = handle.toLowerCase();
  if (controlDb.isBlocked('subdomain', normalized)) {
    return null;
  }
  let space = controlDb.findSpaceBySubdomain(normalized);
  let viaAlias = false;
  if (!space) {
    const alias = controlDb.findHandleAlias(normalized);
    if (alias) {
      space = controlDb.findSpaceByDid(alias.target_space_did);
      viaAlias = true;
    }
  }
  if (!space || space.status !== 'active' || controlDb.isBlocked('space_did', space.space_did)) {
    return null;
  }
  const canonicalHandle = space.subdomain ?? normalized;
  if (controlDb.isBlocked('subdomain', canonicalHandle)) {
    return null;
  }
  const account = controlDb.findAccountById(space.account_id);
  if (!account || account.status !== 'active') {
    return null;
  }
  return { space, canonicalHandle, viaAlias };
}

export function isStorefrontRootHost(
  req: FastifyRequest,
  config: ServerConfig,
  controlDb: ControlPlaneDb,
): boolean {
  const hostCtx = resolveHostContext(req, config, controlDb);
  if (hostCtx.kind === 'storefront-root') {
    return true;
  }
  if (config.enableDevHelpers && hostCtx.kind === 'core') {
    return true;
  }
  return false;
}

export function buildPaidSubdomainRedirectUrl(
  req: FastifyRequest,
  config: ServerConfig,
  handle: string,
  subPath: string,
): string {
  const protocol = req.protocol === 'https' ? 'https' : 'http';
  return `${protocol}://${handle}.${config.storefrontDomain}${subPath}`;
}

export async function loadValidatedSiteForHost(
  req: FastifyRequest,
  reply: FastifyReply,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    spaceStoreManager: SpaceStoreManager;
  },
): Promise<{
  space: SpaceRow;
  site: SiteDocument;
  storefrontUrl: string;
} | null> {
  const { config, controlDb, spaceStoreManager } = deps;
  const resolved = resolveStorefrontSpace(req, config, controlDb);
  if (!resolved) {
    return null;
  }
  const { space, hostname, viaSubdomain } = resolved;
  if (space.status !== 'active' || controlDb.isBlocked('space_did', space.space_did)) {
    return null;
  }
  if (viaSubdomain && !isPaidSubdomainEligible(space, controlDb)) {
    return null;
  }

  const entry = await spaceStoreManager.getPublicEntry(
    space.space_did,
    '/apps/storefront/site.json',
  );
  if (!entry) {
    return null;
  }

  const parsed = SiteDocumentSchema.safeParse(JSON.parse(bytesToUtf8(entry.bytes)));
  if (!parsed.success || parsed.data.spaceDid !== space.space_did) {
    reply.log.warn(
      { spaceDid: space.space_did },
      'Rejected invalid site.json during storefront discovery',
    );
    return null;
  }

  const protocol = req.protocol === 'https' ? 'https' : 'http';
  return {
    space,
    site: parsed.data,
    storefrontUrl: `${protocol}://${hostname}/`,
  };
}

export async function loadValidatedSiteByHandle(
  handle: string,
  deps: {
    controlDb: ControlPlaneDb;
    spaceStoreManager: SpaceStoreManager;
  },
  localeInput?: string,
): Promise<
  | { space: SpaceRow; site: SiteDocument; canonicalHandle: string; viaAlias: boolean }
  | { error: string }
> {
  const { controlDb, spaceStoreManager } = deps;
  const isEs = localeInput?.trim().toLowerCase().startsWith('es') ?? false;
  const normalized = handle.toLowerCase();
  const resolved = resolveSpaceRecordByHandleOrAlias(normalized, controlDb);
  if (!resolved) {
    return {
      error: isEs
        ? `No se encontró ninguna página activa para "${normalized}".`
        : `No active storefront found for "${normalized}".`,
    };
  }

  const entry = await spaceStoreManager.getPublicEntry(
    resolved.space.space_did,
    '/apps/storefront/site.json',
  );
  if (!entry) {
    return {
      error: isEs
        ? 'Esta página aún no ha publicado su site.json.'
        : 'Storefront has not published site.json yet.',
    };
  }

  const parsed = SiteDocumentSchema.safeParse(JSON.parse(bytesToUtf8(entry.bytes)));
  if (!parsed.success || parsed.data.spaceDid !== resolved.space.space_did) {
    return {
      error: isEs
        ? 'El archivo site.json publicado no pasó la validación.'
        : 'Published site.json failed schema validation.',
    };
  }

  return {
    space: resolved.space,
    site: parsed.data,
    canonicalHandle: resolved.canonicalHandle,
    viaAlias: resolved.viaAlias,
  };
}

/**
 * Registers protocol-level public discovery, handle proof, public `site.json`
 * manifest, and loopback Caddy On-Demand TLS endpoints.
 *
 * These JSON endpoints stay in the AGPL foundation server so any external or
 * commercial web renderer can consume public Space data over HTTP.
 */
export function registerDiscoveryRoutes(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    spaceStoreManager: SpaceStoreManager;
    handleRegistrySigner: HandleRegistrySigner;
    now?: () => number;
  },
): void {
  const { config, controlDb, spaceStoreManager, handleRegistrySigner } = deps;
  const nowMs = deps.now ?? (() => Date.now());

  /**
   * Loopback-only Caddy On-Demand TLS `ask` gate.
   * Caddy queries `GET http://127.0.0.1:3000/internal/caddy/tls-ask?domain=<host>`
   * before issuing a Let's Encrypt certificate for an arbitrary custom domain.
   */
  app.get('/internal/caddy/tls-ask', async (req, reply) => {
    const forwarded = req.headers['x-forwarded-for'];
    if (!isLoopbackAddress(req.socket.remoteAddress) || forwarded !== undefined) {
      return reply.code(403).send({ allowed: false });
    }

    const q = req.query as { domain?: unknown } | undefined;
    const rawDomain =
      typeof q?.domain === 'string' ? q.domain.trim().toLowerCase().replace(/\.+$/, '') : '';
    if (!rawDomain || rawDomain.length > 253) {
      return reply.code(403).send({ allowed: false });
    }

    const space = controlDb.findSpaceByCustomDomain(rawDomain);
    if (!space || !isCustomDomainActiveForSpace(space, controlDb)) {
      return reply.code(403).send({ allowed: false });
    }

    return reply.code(200).send({ allowed: true });
  });

  const serveSiteJson = async (req: FastifyRequest, reply: FastifyReply) => {
    const loaded = await loadValidatedSiteForHost(req, reply, {
      config,
      controlDb,
      spaceStoreManager,
    });
    if (!loaded) {
      return reply.code(404).send({
        code: 'STOREFRONT_NOT_FOUND',
        message: 'Storefront site.json not found.',
      });
    }
    return reply.code(200).header('Cache-Control', 'public, max-age=30').send(loaded.site);
  };

  app.get('/site.json', serveSiteJson);
  app.get('/.well-known/molecular-site.json', serveSiteJson);

  app.get('/.well-known/molecular-registry.json', async (_req, reply) => {
    return reply
      .code(200)
      .header('Cache-Control', 'public, max-age=300')
      .send({
        version: 1,
        domain: config.storefrontDomain,
        issuerDid: handleRegistrySigner.issuerDid,
      });
  });

  app.get('/.well-known/handle-proof.json', async (req, reply) => {
    const resolved = resolveStorefrontSpace(req, config, controlDb);
    const subdomain = resolved?.space.subdomain;
    if (!resolved || !subdomain) {
      return reply.code(404).send({
        code: 'HANDLE_PROOF_NOT_FOUND',
        message: 'No active handle lease proof found for this host.',
      });
    }
    const { space, viaSubdomain } = resolved;
    if (
      space.status !== 'active' ||
      controlDb.isBlocked('space_did', space.space_did) ||
      (viaSubdomain && !isPaidSubdomainEligible(space, controlDb))
    ) {
      return reply.code(404).send({
        code: 'HANDLE_PROOF_NOT_FOUND',
        message: 'No active handle lease proof found for this host.',
      });
    }

    const nowIso = new Date(nowMs()).toISOString();
    const lease = controlDb.findActiveHandleLease(subdomain, nowIso);
    if (!lease || lease.status === 'released') {
      return reply.code(404).send({
        code: 'HANDLE_PROOF_NOT_FOUND',
        message: 'No active handle lease proof found for this host.',
      });
    }

    return reply
      .code(200)
      .header('Cache-Control', 'public, max-age=60')
      .send(handleRegistrySigner.signLease(lease));
  });

  app.get<{ Params: { handle: string } }>('/@:handle/site.json', async (req, reply) => {
    if (!isStorefrontRootHost(req, config, controlDb)) {
      return reply.code(404).send({
        code: 'STOREFRONT_NOT_FOUND',
        message: 'Storefront site.json not found.',
      });
    }
    const handle = req.params.handle.toLowerCase();
    const loaded = await loadValidatedSiteByHandle(handle, { controlDb, spaceStoreManager });
    if ('error' in loaded) {
      return reply.code(404).send({
        code: 'STOREFRONT_NOT_FOUND',
        message: 'Storefront site.json not found.',
      });
    }
    if (loaded.viaAlias && isPaidSubdomainEligible(loaded.space, controlDb)) {
      return reply.redirect(
        buildPaidSubdomainRedirectUrl(req, config, loaded.canonicalHandle, '/site.json'),
        301,
      );
    }
    return reply.code(200).header('Cache-Control', 'public, max-age=30').send(loaded.site);
  });

  app.get<{ Params: { handle: string } }>('/@:handle/handle-proof.json', async (req, reply) => {
    if (!isStorefrontRootHost(req, config, controlDb)) {
      return reply.code(404).send({
        code: 'HANDLE_PROOF_NOT_FOUND',
        message: 'No active handle lease proof found.',
      });
    }
    const handle = req.params.handle.toLowerCase();
    const resolved = resolveSpaceRecordByHandleOrAlias(handle, controlDb);
    if (!resolved) {
      return reply.code(404).send({
        code: 'HANDLE_PROOF_NOT_FOUND',
        message: 'No active handle lease proof found.',
      });
    }

    if (isPaidSubdomainEligible(resolved.space, controlDb)) {
      return reply.redirect(
        buildPaidSubdomainRedirectUrl(
          req,
          config,
          resolved.canonicalHandle,
          '/.well-known/handle-proof.json',
        ),
        301,
      );
    }

    const nowIso = new Date(nowMs()).toISOString();
    const activeLease = controlDb.findActiveHandleLease(resolved.canonicalHandle, nowIso);
    if (!activeLease || activeLease.status === 'released') {
      return reply.code(404).send({
        code: 'HANDLE_PROOF_NOT_FOUND',
        message: 'No active handle lease proof found.',
      });
    }

    const reservedLease = controlDb.findReservedVanityLeaseForSpace(
      resolved.space.space_did,
      nowIso,
    );

    return reply
      .code(200)
      .header('Cache-Control', 'public, max-age=60')
      .send({
        receipt: handleRegistrySigner.signLease(activeLease),
        reservedVanityReceipt:
          reservedLease && reservedLease.status !== 'released'
            ? handleRegistrySigner.signLease(reservedLease)
            : null,
      });
  });
}
