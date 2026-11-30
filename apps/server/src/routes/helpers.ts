import type { FastifyReply, FastifyRequest } from 'fastify';
import type { ZodError } from 'zod';

import type { AuthenticatedContext, AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb, SpaceRow } from '../db/control-plane.js';

export type HostContext =
  | { kind: 'core'; hostname: string }
  | { kind: 'storefront-root'; hostname: string }
  | { kind: 'storefront-subdomain'; hostname: string; subdomain: string }
  | { kind: 'storefront-custom-domain'; hostname: string; space: SpaceRow }
  | { kind: 'unknown'; hostname: string };

export function extractHostname(req: FastifyRequest, config: ServerConfig): string {
  const devOverride =
    config.allowDevHostHeader && typeof req.headers['x-molecular-host'] === 'string'
      ? req.headers['x-molecular-host']
      : undefined;

  const raw = (devOverride ?? req.headers.host ?? '').trim().toLowerCase();
  // Strip IPv6 brackets or :port suffix
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']');
    return end >= 0 ? raw.slice(1, end) : raw;
  }
  const colonIdx = raw.indexOf(':');
  return colonIdx >= 0 ? raw.slice(0, colonIdx) : raw;
}

export function resolveHostContext(
  req: FastifyRequest,
  config: ServerConfig,
  controlDb: ControlPlaneDb,
): HostContext {
  const hostname = extractHostname(req, config);

  if (hostname === config.storefrontDomain) {
    return { kind: 'storefront-root', hostname };
  }

  const storefrontSuffix = `.${config.storefrontDomain}`;
  if (hostname.endsWith(storefrontSuffix)) {
    const subdomain = hostname.slice(0, -storefrontSuffix.length);
    if (subdomain.length > 0 && !subdomain.includes('.')) {
      return { kind: 'storefront-subdomain', hostname, subdomain };
    }
  }

  if (
    hostname === config.coreDomain ||
    hostname === `api.${config.coreDomain}` ||
    hostname === `sync.${config.coreDomain}` ||
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === ''
  ) {
    return { kind: 'core', hostname };
  }

  const customSpace = controlDb.findSpaceByCustomDomain(hostname);
  if (customSpace) {
    return { kind: 'storefront-custom-domain', hostname, space: customSpace };
  }

  return { kind: 'unknown', hostname };
}

export function assertCoreHost(
  req: FastifyRequest,
  reply: FastifyReply,
  config: ServerConfig,
  controlDb: ControlPlaneDb,
): boolean {
  const ctx = resolveHostContext(req, config, controlDb);
  if (ctx.kind !== 'core') {
    reply.code(404).send({
      code: 'NOT_FOUND',
      message: 'API endpoint is not exposed on storefront domains.',
    });
    return false;
  }
  return true;
}

export function extractBearerToken(req: FastifyRequest): string | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return undefined;
  }
  return header.slice('Bearer '.length).trim();
}

export function requireAuth(
  req: FastifyRequest,
  reply: FastifyReply,
  authService: AuthService,
): AuthenticatedContext | null {
  const token = extractBearerToken(req);
  const ctx = authService.verifyBearerToken(token);
  if (!ctx) {
    reply.code(401).send({
      code: 'UNAUTHORIZED',
      message: 'Valid bearer session token required.',
    });
    return null;
  }
  return ctx;
}

export function sendZodError(reply: FastifyReply, error: ZodError): void {
  reply.code(400).send({
    code: 'VALIDATION_ERROR',
    message: error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '),
    details: error.issues,
  });
}
