import crypto from 'node:crypto';

import {
  ClaimHandleRequestSchema,
  PruneRequestSchema,
  PutRootManifestRequestSchema,
  RedeemVoucherRequestSchema,
  RegisterSpaceRequestSchema,
  SetCustomDomainRequestSchema,
  SubdomainSchema,
} from '@molecular/shims';
import type { FastifyInstance } from 'fastify';

import type { AuthService } from '../auth/service.js';
import { PLAN_TIER_PRESETS, type ServerConfig } from '../config.js';
import type { ControlPlaneDb, SpaceRow } from '../db/control-plane.js';
import { withTransaction } from '../db/sqlite.js';
import { hashVoucherCode } from '../db/vouchers.js';
import { type HandleRegistrySigner, RESERVED_SUBDOMAINS } from '../handles/registry-signer.js';
import type { ObjectStorageAdapter } from '../media/object-storage.js';
import type { SpaceStoreManager } from '../storage/space-store-manager.js';
import {
  buildCustomDomainDnsInstructions,
  type CustomDomainDnsResolver,
  generateCustomDomainVerificationToken,
  normalizeAndValidateCustomDomain,
  verifyCustomDomainDns,
} from '../handles/custom-domain-verifier.js';
import { assertCoreHost, requireAuth, sendZodError } from './helpers.js';

const LOWERCASE_LETTERS = 'abcdefghijklmnopqrstuvwxyz';
const MS_PER_DAY = 24 * 60 * 60 * 1000;
const MAX_ACTIVE_FREE_RESERVATIONS_PER_ACCOUNT = 1;

function randomThreeLetterSuffix(): string {
  let out = '';
  for (let i = 0; i < 3; i++) {
    out += LOWERCASE_LETTERS[crypto.randomInt(0, LOWERCASE_LETTERS.length)]!;
  }
  return out;
}

function allocateFreeHandle(
  baseSubdomain: string,
  controlDb: ControlPlaneDb,
  nowIso: string,
): string {
  const trimmedBase = baseSubdomain.slice(0, 40).replace(/-+$/, '') || 'space';
  for (let attempt = 0; attempt < 16; attempt++) {
    const candidate = `${trimmedBase}-${randomThreeLetterSuffix()}`;
    if (
      !RESERVED_SUBDOMAINS.has(candidate) &&
      !controlDb.isBlocked('subdomain', candidate) &&
      !controlDb.findSpaceBySubdomain(candidate) &&
      !controlDb.findHandleAlias(candidate) &&
      !controlDb.findActiveHandleLease(candidate, nowIso)
    ) {
      return candidate;
    }
  }
  throw new Error('Unable to allocate a unique free handle; please try another name.');
}

function serializeSpace(
  row: SpaceRow,
  controlDb: ControlPlaneDb,
  handleRegistrySigner: HandleRegistrySigner,
  cnameTarget: string,
  nowIso: string,
) {
  const reservedLease = controlDb.findReservedVanityLeaseForSpace(row.space_did, nowIso);
  const activeLease = row.subdomain
    ? controlDb.findActiveHandleLease(row.subdomain, nowIso)
    : null;
  const customDomainDns =
    row.custom_domain && row.custom_domain_verification_token
      ? buildCustomDomainDnsInstructions(
          row.custom_domain,
          row.custom_domain_verification_token,
          cnameTarget,
        )
      : null;

  return {
    spaceDid: row.space_did,
    accountId: row.account_id,
    kind: row.kind ?? 'homestead',
    nvmeCapBytes: row.nvme_cap_bytes !== null && row.nvme_cap_bytes !== undefined ? Number(row.nvme_cap_bytes) : null,
    subdomain: row.subdomain,
    customDomain: row.custom_domain,
    customDomainStatus: row.custom_domain_status ?? null,
    customDomainVerifiedAt: row.custom_domain_verified_at ?? null,
    customDomainLastCheckedAt: row.custom_domain_last_checked_at ?? null,
    customDomainLastError: row.custom_domain_last_error ?? null,
    customDomainDns,
    nvmeUsedBytes: row.nvme_used_bytes,
    s3UsedBytes: row.s3_used_bytes,
    status: row.status,
    createdAt: row.created_at,
    reservedHandle:
      reservedLease && reservedLease.expires_at
        ? { handle: reservedLease.handle, expiresAt: reservedLease.expires_at }
        : null,
    handleLease:
      activeLease && activeLease.status !== 'released'
        ? handleRegistrySigner.signLease(activeLease)
        : null,
  };
}

export function registerSpaceRoutes(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    authService: AuthService;
    spaceStoreManager: SpaceStoreManager;
    handleRegistrySigner: HandleRegistrySigner;
    objectStorage?: ObjectStorageAdapter;
    dnsResolver?: CustomDomainDnsResolver;
    now?: () => number;
  },
): void {
  const {
    config,
    controlDb,
    authService,
    spaceStoreManager,
    handleRegistrySigner,
    objectStorage,
    dnsResolver,
  } = deps;
  const nowMs = deps.now ?? (() => Date.now());
  const toSpaceResponse = (row: SpaceRow, nowIso: string) =>
    serializeSpace(row, controlDb, handleRegistrySigner, config.cnameTarget, nowIso);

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

  app.get('/api/v1/account/manifest', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const row = controlDb.getRootManifest(auth.account.id);
    if (!row) {
      return reply.code(200).send({ manifest: null });
    }

    return reply.code(200).send({
      manifest: {
        revision: Number(row.revision),
        encryptedManifest: JSON.parse(row.encrypted_manifest_json),
        updatedAt: row.updated_at,
      },
    });
  });

  app.put(
    '/api/v1/account/manifest',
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

      const parsed = PutRootManifestRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const result = controlDb.upsertRootManifest({
        accountId: auth.account.id,
        expectedRevision: parsed.data.expectedRevision,
        encryptedManifestJson: JSON.stringify(parsed.data.encryptedManifest),
        nowIso: new Date(nowMs()).toISOString(),
      });

      if (!result.ok) {
        return reply.code(409).send({
          code: 'MANIFEST_CONFLICT',
          message: `RootManifest revision conflict: expected ${parsed.data.expectedRevision}, current is ${result.currentRevision}.`,
          currentRevision: result.currentRevision,
        });
      }

      return reply.code(200).send({
        revision: Number(result.row.revision),
        updatedAt: result.row.updated_at,
      });
    },
  );

  app.post(
    '/api/v1/account/redeem-voucher',
    {
      config: {
        rateLimit: {
          max: 10,
          timeWindow: '15 minutes',
        },
      },
    },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = RedeemVoucherRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const codeHash = hashVoucherCode(parsed.data.code);
      if (!codeHash) {
        return reply.code(400).send({
          code: 'VOUCHER_INVALID',
          message: 'Activation code is invalid, expired, or already used.',
        });
      }

      const nowIso = new Date(nowMs()).toISOString();
      try {
        const redeemed = controlDb.redeemPlanVoucher({
          codeHash,
          accountId: auth.account.id,
          nowIso,
        });
        return reply.code(200).send({
          planTier: redeemed.planTier,
          planExpiresAt: redeemed.planExpiresAt,
          quota: redeemed.quota,
        });
      } catch (err) {
        const coded = err as Error & { code?: string };
        if (coded.code === 'VOUCHER_INVALID') {
          return reply.code(400).send({ code: 'VOUCHER_INVALID', message: coded.message });
        }
        if (coded.code === 'ALREADY_HIGHER_TIER') {
          return reply.code(409).send({ code: 'ALREADY_HIGHER_TIER', message: coded.message });
        }
        if (coded.code === 'ACCOUNT_NOT_FOUND') {
          return reply.code(404).send({ code: 'ACCOUNT_NOT_FOUND', message: coded.message });
        }
        throw err;
      }
    },
  );

  app.get('/api/v1/spaces', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const nowIso = new Date(nowMs()).toISOString();
    const spaces = controlDb
      .listSpacesByAccount(auth.account.id)
      .map((row) => toSpaceResponse(row, nowIso));
    return reply.code(200).send({ spaces });
  });

  app.get<{ Params: { spaceDid: string } }>('/api/v1/spaces/:spaceDid', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const spaceDid = decodeURIComponent(req.params.spaceDid);
    const space = controlDb.findSpaceByDid(spaceDid);
    if (!space || space.status !== 'active') {
      return reply.code(404).send({
        code: 'SPACE_NOT_FOUND',
        message: 'Space not found.',
      });
    }

    const nowIso = new Date(nowMs()).toISOString();
    if (space.account_id === auth.account.id) {
      return reply.code(200).send(toSpaceResponse(space, nowIso));
    }

    if ((space.kind ?? 'homestead') === 'chat') {
      return reply.code(404).send({
        code: 'SPACE_NOT_FOUND',
        message: 'Space not found.',
      });
    }

    // Non-owner members (e.g. invited collaborators/stewards) receive only public routing metadata.
    return reply.code(200).send({
      spaceDid: space.space_did,
      kind: space.kind ?? 'homestead',
      subdomain: space.subdomain,
      customDomain: space.custom_domain,
      customDomainStatus: space.custom_domain_status ?? null,
      status: space.status,
    });
  });

  app.post(
    '/api/v1/spaces',
    {
      config: {
        rateLimit: {
          max: 20,
          timeWindow: '15 minutes',
        },
      },
    },
    async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;
    const auth = requireAuth(req, reply, authService);
    if (!auth) return;

    const parsed = RegisterSpaceRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      sendZodError(reply, parsed.error);
      return;
    }

    const { spaceDid, subdomain, kind: requestedKind, nvmeCapBytes } = parsed.data;
    const spaceKind = requestedKind ?? 'homestead';
    const effectiveSubdomain = spaceKind === 'chat' ? undefined : subdomain;
    const effectiveNvmeCapBytes =
      nvmeCapBytes !== undefined
        ? nvmeCapBytes
        : spaceKind === 'chat'
          ? 256 * 1024 // Default 256 KB per dedicated conversation Space
          : null;
    const currentMs = nowMs();
    const nowIso = new Date(currentMs).toISOString();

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
      return reply.code(200).send(toSpaceResponse(existingSpace, nowIso));
    }

    const accountSpaces = controlDb
      .listSpacesByAccount(auth.account.id)
      .filter((s) => s.status === 'active');

    if (spaceKind === 'homestead') {
      const maxSpaces = PLAN_TIER_PRESETS[auth.account.plan_tier].maxSpaces;
      const activeHomesteadCount = accountSpaces.filter(
        (s) => (s.kind ?? 'homestead') === 'homestead',
      ).length;
      if (activeHomesteadCount >= maxSpaces) {
        return reply.code(403).send({
          code: 'SPACE_LIMIT_REACHED',
          message: `Your ${auth.account.plan_tier} plan allows up to ${maxSpaces} active Spaces.`,
        });
      }
    } else {
      const maxNonHomesteadByTier = { free: 25, starter: 100, pro: 500 } as const;
      const maxSecondary = maxNonHomesteadByTier[auth.account.plan_tier];
      const activeSecondaryCount = accountSpaces.filter(
        (s) => (s.kind ?? 'homestead') !== 'homestead',
      ).length;
      if (activeSecondaryCount >= maxSecondary) {
        return reply.code(403).send({
          code: 'SPACE_LIMIT_REACHED',
          message: `Your ${auth.account.plan_tier} plan allows up to ${maxSecondary} active chat/group Spaces.`,
        });
      }
    }

    if (
      effectiveSubdomain &&
      (RESERVED_SUBDOMAINS.has(effectiveSubdomain) ||
        controlDb.isBlocked('subdomain', effectiveSubdomain))
    ) {
      return reply.code(409).send({
        code: 'SUBDOMAIN_UNAVAILABLE',
        message: `Subdomain "${effectiveSubdomain}" is reserved or unavailable.`,
      });
    }

    try {
      const created = withTransaction(controlDb.db, () => {
        let resolvedSubdomain: string | null = null;
        let shouldReserveVanity = false;

        if (effectiveSubdomain) {
          if (auth.account.plan_tier === 'free') {
            // Free accounts receive a random 3-letter suffix on pathed URLs (`sites.<domain>/@handle-xyz`)
            // and automatically receive a 30-day soft reservation on the clean vanity handle if available.
            resolvedSubdomain = allocateFreeHandle(effectiveSubdomain, controlDb, nowIso);
            const canReserveClean =
              config.handleReservationDays > 0 &&
              !controlDb.findSpaceBySubdomain(effectiveSubdomain) &&
              !controlDb.findHandleAlias(effectiveSubdomain) &&
              !controlDb.findActiveHandleLease(effectiveSubdomain, nowIso) &&
              controlDb.countActiveReservationsForAccount(auth.account.id, nowIso) <
                MAX_ACTIVE_FREE_RESERVATIONS_PER_ACCOUNT;
            shouldReserveVanity = canReserveClean;
          } else {
            const existingSub = controlDb.findSpaceBySubdomain(effectiveSubdomain);
            if (existingSub && existingSub.space_did !== spaceDid) {
              const err = new Error(`Subdomain "${effectiveSubdomain}" is already claimed.`) as Error & {
                code?: string;
              };
              err.code = 'SUBDOMAIN_TAKEN';
              throw err;
            }
            const existingAlias = controlDb.findHandleAlias(effectiveSubdomain);
            if (existingAlias && existingAlias.target_space_did !== spaceDid) {
              const err = new Error(`Subdomain "${effectiveSubdomain}" is already claimed.`) as Error & {
                code?: string;
              };
              err.code = 'SUBDOMAIN_TAKEN';
              throw err;
            }
            const activeLease = controlDb.findActiveHandleLease(effectiveSubdomain, nowIso);
            if (activeLease && activeLease.owner_account_id !== auth.account.id) {
              const err = new Error(
                activeLease.status === 'reserved'
                  ? `Handle "${effectiveSubdomain}" is currently reserved until ${activeLease.expires_at ?? 'expiry'}.`
                  : `Subdomain "${effectiveSubdomain}" is already claimed.`,
              ) as Error & { code?: string; reservedUntil?: string | null };
              err.code = activeLease.status === 'reserved' ? 'HANDLE_RESERVED' : 'SUBDOMAIN_TAKEN';
              err.reservedUntil = activeLease.expires_at;
              throw err;
            }
            resolvedSubdomain = effectiveSubdomain;
          }
        }

        const space = controlDb.registerSpace({
          spaceDid,
          accountId: auth.account.id,
          subdomain: resolvedSubdomain,
          kind: spaceKind,
          nvmeCapBytes: effectiveNvmeCapBytes,
        });

        if (resolvedSubdomain) {
          controlDb.upsertHandleLease({
            handle: resolvedSubdomain,
            kind: auth.account.plan_tier === 'free' ? 'pathed_free' : 'vanity_subdomain',
            status: 'active',
            ownerAccountId: auth.account.id,
            ownerDid: auth.account.auth_did,
            targetSpaceDid: space.space_did,
            expiresAt: null,
            nowIso,
          });
        }

        if (subdomain && shouldReserveVanity) {
          const expiresAt = new Date(
            currentMs + config.handleReservationDays * MS_PER_DAY,
          ).toISOString();
          controlDb.upsertHandleLease({
            handle: subdomain,
            kind: 'vanity_subdomain',
            status: 'reserved',
            ownerAccountId: auth.account.id,
            ownerDid: auth.account.auth_did,
            targetSpaceDid: space.space_did,
            expiresAt,
            nowIso,
          });
        }

        return space;
      });

      return reply.code(201).send(toSpaceResponse(created, nowIso));
    } catch (err) {
      const coded = err as Error & { code?: string; reservedUntil?: string | null };
      if (coded.code === 'HANDLE_RESERVED') {
        return reply.code(409).send({
          code: 'HANDLE_RESERVED',
          message: coded.message,
          reservedUntil: coded.reservedUntil ?? null,
        });
      }
      if (coded.code === 'SUBDOMAIN_TAKEN') {
        return reply.code(409).send({
          code: 'SUBDOMAIN_TAKEN',
          message: coded.message,
        });
      }
      throw err;
    }
  });

  app.post<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/handle',
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = ClaimHandleRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const targetHandle = parsed.data.handle;
      const nowIso = new Date(nowMs()).toISOString();

      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Space not found for this account.',
        });
      }
      if ((space.kind ?? 'homestead') === 'chat') {
        return reply.code(400).send({
          code: 'INVALID_SPACE_KIND',
          message: 'Public handles cannot be claimed for conversation Spaces.',
        });
      }

      if (
        RESERVED_SUBDOMAINS.has(targetHandle) ||
        controlDb.isBlocked('subdomain', targetHandle)
      ) {
        return reply.code(409).send({
          code: 'SUBDOMAIN_UNAVAILABLE',
          message: `Subdomain "${targetHandle}" is reserved or unavailable.`,
        });
      }

      if (auth.account.plan_tier === 'free') {
        if (space.subdomain) {
          return reply.code(403).send({
            code: 'PAID_PLAN_REQUIRED',
            message: 'Claiming a dedicated vanity subdomain requires a Starter or Pro plan.',
          });
        }
        // Allow Free accounts whose Space has no handle yet (e.g. signed in via /login) to claim a free pathed handle.
        const updated = withTransaction(controlDb.db, () => {
          const allocated = allocateFreeHandle(targetHandle, controlDb, nowIso);
          controlDb.db
            .prepare('UPDATE spaces SET subdomain = ? WHERE space_did = ?')
            .run(allocated, spaceDid);
          const canReserveClean =
            config.handleReservationDays > 0 &&
            !controlDb.findSpaceBySubdomain(targetHandle) &&
            !controlDb.findHandleAlias(targetHandle) &&
            !controlDb.findActiveHandleLease(targetHandle, nowIso) &&
            controlDb.countActiveReservationsForAccount(auth.account.id, nowIso) <
              MAX_ACTIVE_FREE_RESERVATIONS_PER_ACCOUNT;
          if (canReserveClean) {
            const expiresAt = new Date(
              nowMs() + config.handleReservationDays * 24 * 60 * 60 * 1000,
            ).toISOString();
            controlDb.upsertHandleLease({
              handle: targetHandle,
              kind: 'vanity_subdomain',
              status: 'reserved',
              ownerAccountId: auth.account.id,
              ownerDid: auth.account.auth_did,
              targetSpaceDid: spaceDid,
              expiresAt,
              nowIso,
            });
          }
          return controlDb.findSpaceByDid(spaceDid)!;
        });
        return reply.code(200).send(toSpaceResponse(updated, nowIso));
      }

      try {
        const result = controlDb.claimVanityHandleForSpace({
          spaceDid,
          accountId: auth.account.id,
          ownerDid: auth.account.auth_did,
          newHandle: targetHandle,
          nowIso,
        });
        return reply.code(200).send(toSpaceResponse(result.space, nowIso));
      } catch (err) {
        const coded = err as Error & { code?: string; reservedUntil?: string | null };
        if (coded.code === 'HANDLE_RESERVED') {
          return reply.code(409).send({
            code: 'HANDLE_RESERVED',
            message: coded.message,
            reservedUntil: coded.reservedUntil ?? null,
          });
        }
        if (coded.code === 'SUBDOMAIN_TAKEN') {
          return reply.code(409).send({
            code: 'SUBDOMAIN_TAKEN',
            message: coded.message,
          });
        }
        if (coded.code === 'SPACE_NOT_FOUND') {
          return reply.code(404).send({
            code: 'SPACE_NOT_FOUND',
            message: coded.message,
          });
        }
        throw err;
      }
    },
  );

  app.get<{ Params: { handle: string } }>('/api/v1/handles/:handle', async (req, reply) => {
    if (!assertCoreHost(req, reply, config, controlDb)) return;

    const parsed = SubdomainSchema.safeParse(req.params.handle);
    if (!parsed.success) {
      sendZodError(reply, parsed.error);
      return;
    }

    const handle = parsed.data;
    const nowIso = new Date(nowMs()).toISOString();

    if (RESERVED_SUBDOMAINS.has(handle) || controlDb.isBlocked('subdomain', handle)) {
      return reply.code(200).send({
        handle,
        domain: config.storefrontDomain,
        available: false,
        status: 'unavailable',
      });
    }

    const activeLease = controlDb.findActiveHandleLease(handle, nowIso);
    if (activeLease && activeLease.status !== 'released') {
      const targetSpaceDid = activeLease.target_space_did;
      const state = targetSpaceDid
        ? await spaceStoreManager.loadMaterializedControlState(targetSpaceDid).catch(() => null)
        : null;
      return reply.code(200).send({
        handle,
        domain: config.storefrontDomain,
        available: false,
        status: activeLease.status,
        kind: activeLease.kind,
        receipt: handleRegistrySigner.signLease(activeLease),
        ...(targetSpaceDid ? { spaceDid: targetSpaceDid } : {}),
        ...(state?.dropboxPubKey ? { dropboxPubKey: state.dropboxPubKey } : {}),
      });
    }

    const directSpace = controlDb.findSpaceBySubdomain(handle);
    if (directSpace && directSpace.status === 'active') {
      const state = await spaceStoreManager
        .loadMaterializedControlState(directSpace.space_did)
        .catch(() => null);
      return reply.code(200).send({
        handle,
        domain: config.storefrontDomain,
        available: false,
        status: 'active',
        spaceDid: directSpace.space_did,
        ...(state?.dropboxPubKey ? { dropboxPubKey: state.dropboxPubKey } : {}),
      });
    }

    if (directSpace || controlDb.findHandleAlias(handle)) {
      return reply.code(200).send({
        handle,
        domain: config.storefrontDomain,
        available: false,
        status: 'unavailable',
      });
    }

    return reply.code(200).send({
      handle,
      domain: config.storefrontDomain,
      available: true,
      status: 'available',
    });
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

  app.post<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/custom-domain',
    {
      config: {
        rateLimit: {
          max: 15,
          timeWindow: '15 minutes',
        },
      },
    },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      if (auth.account.plan_tier !== 'pro') {
        return reply.code(403).send({
          code: 'PRO_PLAN_REQUIRED',
          message: 'Custom domains require the Pro plan.',
        });
      }

      const parsed = SetCustomDomainRequestSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const validated = normalizeAndValidateCustomDomain(parsed.data.domain, config);
      if (!validated.ok) {
        return reply.code(400).send({
          code: 'INVALID_CUSTOM_DOMAIN',
          message: validated.message,
        });
      }

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Space not found for this account.',
        });
      }
      if ((space.kind ?? 'homestead') === 'chat') {
        return reply.code(400).send({
          code: 'INVALID_SPACE_KIND',
          message: 'Custom domains cannot be attached to conversation Spaces.',
        });
      }

      const nowIso = new Date(nowMs()).toISOString();
      const token = generateCustomDomainVerificationToken();

      try {
        const updated = controlDb.setSpaceCustomDomainPending({
          spaceDid,
          domain: validated.domain,
          verificationToken: token,
          nowIso,
        });
        const serialized = toSpaceResponse(updated, nowIso);
        return reply.code(200).send({
          space: serialized,
          dns: serialized.customDomainDns,
          verified: updated.custom_domain_status === 'verified',
          error: updated.custom_domain_last_error ?? null,
        });
      } catch (err) {
        const coded = err as Error & { code?: string };
        if (coded.code === 'CUSTOM_DOMAIN_TAKEN') {
          return reply.code(409).send({
            code: 'CUSTOM_DOMAIN_TAKEN',
            message: coded.message,
          });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/custom-domain/verify',
    {
      config: {
        rateLimit: {
          max: 10,
          timeWindow: '15 minutes',
        },
      },
    },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      if (auth.account.plan_tier !== 'pro') {
        return reply.code(403).send({
          code: 'PRO_PLAN_REQUIRED',
          message: 'Custom domains require the Pro plan.',
        });
      }

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Space not found for this account.',
        });
      }
      if (!space.custom_domain) {
        return reply.code(400).send({
          code: 'CUSTOM_DOMAIN_NOT_CONFIGURED',
          message: 'No custom domain is configured for this Space.',
        });
      }

      const checkedAtIso = new Date(nowMs()).toISOString();
      let token = space.custom_domain_verification_token;
      if (!token) {
        token = generateCustomDomainVerificationToken();
        controlDb.setSpaceCustomDomainPending({
          spaceDid,
          domain: space.custom_domain,
          verificationToken: token,
          nowIso: checkedAtIso,
        });
      }

      const check = await verifyCustomDomainDns(
        space.custom_domain,
        token,
        config.cnameTarget,
        dnsResolver,
      );

      const updated = controlDb.updateSpaceCustomDomainVerification({
        spaceDid,
        status: check.verified ? 'verified' : 'failed',
        checkedAtIso,
        verifiedAtIso: check.verified ? checkedAtIso : null,
        lastError: check.verified ? null : (check.error ?? 'DNS verification failed.'),
      });

      const serialized = toSpaceResponse(updated!, checkedAtIso);
      return reply.code(200).send({
        space: serialized,
        dns: serialized.customDomainDns,
        verified: check.verified,
        error: check.verified ? null : (check.error ?? 'DNS verification failed.'),
      });
    },
  );

  app.delete<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/custom-domain',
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

      const nowIso = new Date(nowMs()).toISOString();
      const updated = controlDb.clearSpaceCustomDomain(spaceDid, nowIso);
      return reply.code(200).send(toSpaceResponse(updated!, nowIso));
    },
  );

  app.delete<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid',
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
      if ((space.kind ?? 'homestead') === 'homestead') {
        return reply.code(400).send({
          code: 'CANNOT_DELETE_PERSONAL_SPACE',
          message: 'Your permanent Personal Space cannot be deleted directly.',
        });
      }

      if (objectStorage) {
        const assets = controlDb.listMediaAssetsBySpace(spaceDid);
        for (const asset of assets) {
          await objectStorage.deleteObject(asset.s3_key).catch(() => {});
        }
      }

      await spaceStoreManager.purgeSpaceData(spaceDid);
      withTransaction(controlDb.db, () => {
        controlDb.db.prepare('DELETE FROM spaces WHERE space_did = ?').run(spaceDid);
      });

      return reply.code(200).send({
        deleted: true,
        spaceDid,
        quota: controlDb.getAccountQuota(auth.account.id),
      });
    },
  );
}
