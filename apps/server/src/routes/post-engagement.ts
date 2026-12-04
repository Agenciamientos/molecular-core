import crypto from 'node:crypto';

import {
  buildSignedPostCommentMessage,
  bytesToUtf8,
  decodeEd25519DidKey,
  fromBase64Url,
  isValidEd25519DidKey,
  type PostCommentsMode,
  PostCommentsModeSchema,
  PostStatusSchema,
  SiteDocumentSchema,
} from '@molecular/protocol';
import { ed25519 } from '@noble/curves/ed25519';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';

import type { AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb, PostCommentRow, PostCommentStatus } from '../db/control-plane.js';
import type { SpaceStoreManager } from '../storage/space-store-manager.js';
import { assertCoreHost, requireAuth, resolveHostContext, sendZodError } from './helpers.js';

const LIKE_SESSION_COOKIE_NAME = 'molecular_like_sid';
const LIKE_SESSION_TOKEN_PATTERN = /^[a-f0-9]{32,64}$/;
const SAFE_POST_ID_PATTERN = /^[a-zA-Z0-9_-]{1,160}$/;
const MAX_LIKES_PER_IP_PER_POST = 3;
const MAX_COMMENT_CLOCK_SKEW_MS = 10 * 60 * 1000;

const MinimalPublicPostSchema = z.object({
  id: z.string().min(1).max(160),
  title: z.string().trim().min(1).max(160).optional(),
  slug: z.string().trim().min(1).max(80).optional(),
  replyToId: z.string().optional(),
  likesEnabled: z.boolean().optional(),
  commentsMode: PostCommentsModeSchema.optional(),
  status: PostStatusSchema.default('published'),
});

const SubmitPostCommentSchema = z.object({
  authorDid: z.string().refine(isValidEd25519DidKey, {
    message: 'Invalid Ed25519 did:key.',
  }),
  authorLabel: z.string().trim().min(1).max(80),
  authorHandle: z.string().trim().min(1).max(64).optional(),
  body: z.string().trim().min(1).max(2000),
  createdAt: z.string().datetime(),
  nonce: z
    .string()
    .trim()
    .min(16)
    .max(64)
    .regex(/^[a-zA-Z0-9_-]+$/),
  signature: z.string().min(1).max(256),
});

const ModeratePostCommentSchema = z.object({
  status: z.enum(['approved', 'rejected']),
});

function serializePublicComment(row: PostCommentRow) {
  return {
    id: row.id,
    spaceDid: row.space_did,
    postId: row.post_id,
    authorDid: row.author_did,
    authorLabel: row.author_label,
    ...(row.author_handle ? { authorHandle: row.author_handle } : {}),
    body: row.body,
    signature: row.signature,
    nonce: row.nonce,
    status: row.status,
    createdAt: row.created_at,
    ...(row.moderated_at ? { moderatedAt: row.moderated_at } : {}),
  };
}

function parseCookieValue(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) {
    return null;
  }
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key === name) {
      return part.slice(eqIdx + 1).trim();
    }
  }
  return null;
}

function hmacHash(key: Uint8Array, domain: string, value: string): string {
  return crypto.createHmac('sha256', key).update(`${domain}:${value}`).digest('hex');
}

function buildLikeSessionCookie(token: string, isHttps: boolean): string {
  const attrs = [
    `${LIKE_SESSION_COOKIE_NAME}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=31536000',
  ];
  if (isHttps) {
    attrs.push('Secure');
  }
  return attrs.join('; ');
}

export function registerPostEngagementRoutes(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    authService: AuthService;
    spaceStoreManager: SpaceStoreManager;
  },
): void {
  const { config, controlDb, authService, spaceStoreManager } = deps;

  const validateHostAndSpace = async (
    req: FastifyRequest,
    reply: FastifyReply,
    rawSpaceDid: string,
    rawPostId: string,
  ): Promise<{
    spaceDid: string;
    postId: string;
    postTitle?: string;
    spaceName?: string;
    likesEnabled: boolean;
    commentsMode: PostCommentsMode;
  } | null> => {
    const spaceDid = decodeURIComponent(rawSpaceDid);
    const postId = decodeURIComponent(rawPostId);

    if (!SAFE_POST_ID_PATTERN.test(postId)) {
      reply.code(400).send({
        code: 'INVALID_POST_ID',
        message: 'Invalid post identifier.',
      });
      return null;
    }

    const hostCtx = resolveHostContext(req, config, controlDb);
    if (hostCtx.kind === 'storefront-subdomain') {
      const hostSpace = controlDb.findSpaceBySubdomain(hostCtx.subdomain);
      if (!hostSpace || hostSpace.space_did !== spaceDid) {
        reply.code(403).send({
          code: 'SPACE_HOST_MISMATCH',
          message: 'Post target Space does not match storefront subdomain.',
        });
        return null;
      }
    } else if (hostCtx.kind === 'storefront-custom-domain') {
      if (hostCtx.space.space_did !== spaceDid) {
        reply.code(403).send({
          code: 'SPACE_HOST_MISMATCH',
          message: 'Post target Space does not match storefront domain.',
        });
        return null;
      }
    } else if (hostCtx.kind === 'unknown') {
      reply.code(404).send({
        code: 'UNKNOWN_HOST',
        message: 'Unrecognized host.',
      });
      return null;
    }

    if (controlDb.isBlocked('space_did', spaceDid)) {
      reply.code(404).send({
        code: 'SPACE_UNAVAILABLE',
        message: 'Target Space is unavailable.',
      });
      return null;
    }

    const space = controlDb.findSpaceByDid(spaceDid);
    if (!space || space.status !== 'active') {
      reply.code(404).send({
        code: 'SPACE_NOT_FOUND',
        message: 'Target Space is not registered or is inactive.',
      });
      return null;
    }

    const siteEntry = await spaceStoreManager.getPublicEntry(spaceDid, '/apps/storefront/site.json');
    let spaceLikesDefault = false;
    let spaceCommentsDefault: PostCommentsMode = 'closed';
    let spaceName: string | undefined;
    if (siteEntry) {
      try {
        const parsedSite = SiteDocumentSchema.safeParse(JSON.parse(bytesToUtf8(siteEntry.bytes)));
        if (parsedSite.success) {
          spaceLikesDefault = parsedSite.data.posts?.likesEnabled ?? false;
          spaceCommentsDefault = parsedSite.data.posts?.commentsMode ?? 'closed';
          spaceName = parsedSite.data.profile.name;
        }
      } catch {
        // Fall back to safe defaults
      }
    }

    const postEntry = await spaceStoreManager.getPublicEntry(spaceDid, `/apps/feed/${postId}`);
    if (!postEntry) {
      reply.code(404).send({
        code: 'POST_NOT_FOUND',
        message: 'Public post not found.',
      });
      return null;
    }

    let postLikesOverride: boolean | undefined;
    let postCommentsOverride: PostCommentsMode | undefined;
    let postTitle: string | undefined;
    try {
      const parsedPost = MinimalPublicPostSchema.safeParse(JSON.parse(bytesToUtf8(postEntry.bytes)));
      if (!parsedPost.success || parsedPost.data.replyToId || parsedPost.data.status === 'draft') {
        reply.code(404).send({
          code: 'POST_NOT_FOUND',
          message: 'Public post not found.',
        });
        return null;
      }
      postLikesOverride = parsedPost.data.likesEnabled;
      postCommentsOverride = parsedPost.data.commentsMode;
      postTitle = parsedPost.data.title;
    } catch {
      reply.code(404).send({
        code: 'POST_NOT_FOUND',
        message: 'Public post not found.',
      });
      return null;
    }

    return {
      spaceDid,
      postId,
      postTitle,
      spaceName,
      likesEnabled: postLikesOverride ?? spaceLikesDefault,
      commentsMode: postCommentsOverride ?? spaceCommentsDefault,
    };
  };

  // --- Post Likes ---

  app.get<{ Params: { spaceDid: string; postId: string } }>(
    '/api/posts/:spaceDid/:postId/likes',
    async (req, reply) => {
      const ctx = await validateHostAndSpace(req, reply, req.params.spaceDid, req.params.postId);
      if (!ctx) return;

      const count = controlDb.countPostLikes(ctx.spaceDid, ctx.postId);
      const rawSession = parseCookieValue(req.headers.cookie, LIKE_SESSION_COOKIE_NAME);
      const liked =
        rawSession && LIKE_SESSION_TOKEN_PATTERN.test(rawSession)
          ? controlDb.hasSessionLikedPost(
              ctx.spaceDid,
              ctx.postId,
              hmacHash(config.vaultKek, 'post-like-session-v1', rawSession),
            )
          : false;

      return reply.code(200).send({
        enabled: ctx.likesEnabled,
        count,
        liked,
      });
    },
  );

  app.post<{ Params: { spaceDid: string; postId: string } }>(
    '/api/posts/:spaceDid/:postId/like',
    {
      bodyLimit: 1024,
      config: {
        rateLimit: {
          max: 30,
          timeWindow: '1 minute',
        },
      },
    },
    async (req, reply) => {
      if (controlDb.isBlocked('ip', req.ip)) {
        return reply.code(403).send({
          code: 'IP_BLOCKED',
          message: 'Requests from this IP address are blocked.',
        });
      }

      const ctx = await validateHostAndSpace(req, reply, req.params.spaceDid, req.params.postId);
      if (!ctx) return;

      if (!ctx.likesEnabled) {
        return reply.code(403).send({
          code: 'LIKES_DISABLED',
          message: 'Likes are disabled for this post.',
        });
      }

      const existingCookie = parseCookieValue(req.headers.cookie, LIKE_SESSION_COOKIE_NAME);
      let sessionToken =
        existingCookie && LIKE_SESSION_TOKEN_PATTERN.test(existingCookie)
          ? existingCookie
          : null;

      if (!sessionToken) {
        sessionToken = crypto.randomBytes(24).toString('hex');
        reply.header(
          'Set-Cookie',
          buildLikeSessionCookie(sessionToken, req.protocol === 'https'),
        );
      }

      const sessionHash = hmacHash(config.vaultKek, 'post-like-session-v1', sessionToken);
      const ipHash = hmacHash(config.vaultKek, 'post-like-ip-v1', req.ip);

      const result = controlDb.togglePostLike({
        spaceDid: ctx.spaceDid,
        postId: ctx.postId,
        sessionHash,
        ipHash,
        maxLikesPerIpPerPost: MAX_LIKES_PER_IP_PER_POST,
      });

      if (result.ipLimited) {
        return reply.code(429).send({
          code: 'LIKE_IP_LIMIT_REACHED',
          message: 'Too many likes for this post from this network.',
          liked: false,
          count: result.count,
        });
      }

      return reply.code(200).send({
        liked: result.liked,
        count: result.count,
      });
    },
  );

  // --- Signed Public Post Comments ---

  app.get<{ Params: { spaceDid: string; postId: string } }>(
    '/api/posts/:spaceDid/:postId/comments',
    async (req, reply) => {
      const ctx = await validateHostAndSpace(req, reply, req.params.spaceDid, req.params.postId);
      if (!ctx) return;

      const comments = controlDb
        .listApprovedPostComments(ctx.spaceDid, ctx.postId)
        .map(serializePublicComment);

      return reply.code(200).send({
        mode: ctx.commentsMode,
        ...(ctx.postTitle ? { postTitle: ctx.postTitle } : {}),
        ...(ctx.spaceName ? { spaceName: ctx.spaceName } : {}),
        comments,
      });
    },
  );

  app.post<{ Params: { spaceDid: string; postId: string } }>(
    '/api/posts/:spaceDid/:postId/comments',
    {
      bodyLimit: 16 * 1024,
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
          message: 'Requests from this IP address are blocked.',
        });
      }

      const parsed = SubmitPostCommentSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const postId = decodeURIComponent(req.params.postId);

      // Verify timestamp freshness and Ed25519 signature BEFORE any Space/post state lookup
      const createdAtMs = Date.parse(parsed.data.createdAt);
      if (
        Number.isNaN(createdAtMs) ||
        Math.abs(Date.now() - createdAtMs) > MAX_COMMENT_CLOCK_SKEW_MS
      ) {
        return reply.code(400).send({
          code: 'COMMENT_TIMESTAMP_EXPIRED',
          message: 'Signed comment timestamp is outside the allowed clock skew window.',
        });
      }

      let sigBytes: Uint8Array;
      let pubKeyBytes: Uint8Array;
      try {
        sigBytes = fromBase64Url(parsed.data.signature);
        pubKeyBytes = decodeEd25519DidKey(parsed.data.authorDid);
      } catch {
        return reply.code(401).send({
          code: 'INVALID_COMMENT_SIGNATURE',
          message: 'Malformed comment signature or authorDid.',
        });
      }

      const canonicalMsg = buildSignedPostCommentMessage({
        spaceDid,
        postId,
        authorDid: parsed.data.authorDid,
        authorLabel: parsed.data.authorLabel,
        authorHandle: parsed.data.authorHandle,
        body: parsed.data.body,
        createdAt: parsed.data.createdAt,
        nonce: parsed.data.nonce,
      });

      if (sigBytes.length !== 64 || !ed25519.verify(sigBytes, canonicalMsg, pubKeyBytes)) {
        return reply.code(401).send({
          code: 'INVALID_COMMENT_SIGNATURE',
          message: 'Comment Ed25519 signature verification failed.',
        });
      }

      const ctx = await validateHostAndSpace(req, reply, req.params.spaceDid, req.params.postId);
      if (!ctx) return;

      if (ctx.commentsMode === 'closed') {
        return reply.code(403).send({
          code: 'COMMENTS_CLOSED',
          message: 'Comments are closed for this post.',
        });
      }

      // Auto-approve in 'open' mode or when the commenter is an active member of the Space
      let status: PostCommentStatus = ctx.commentsMode === 'open' ? 'approved' : 'pending';
      if (status === 'pending') {
        const controlState = await spaceStoreManager.loadMaterializedControlState(ctx.spaceDid);
        if (
          controlState &&
          controlState.members.has(parsed.data.authorDid) &&
          !controlState.revokedDids.has(parsed.data.authorDid)
        ) {
          status = 'approved';
        }
      }

      const id = `cmt_${crypto.randomUUID().replace(/-/g, '')}`;
      const ipHash = hmacHash(config.vaultKek, 'post-comment-ip-v1', req.ip);

      try {
        const row = controlDb.insertPostComment({
          id,
          spaceDid: ctx.spaceDid,
          postId: ctx.postId,
          authorDid: parsed.data.authorDid,
          authorLabel: parsed.data.authorLabel,
          authorHandle: parsed.data.authorHandle ?? null,
          body: parsed.data.body,
          signature: parsed.data.signature,
          nonce: parsed.data.nonce,
          status,
          ipHash,
          createdAt: parsed.data.createdAt,
        });
        return reply.code(201).send({
          status: row.status,
          comment: serializePublicComment(row),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : '';
        if (msg.includes('UNIQUE')) {
          return reply.code(409).send({
            code: 'DUPLICATE_COMMENT_NONCE',
            message: 'This signed comment has already been submitted.',
          });
        }
        throw err;
      }
    },
  );

  // --- Authenticated Space-Owner Comment Moderation & Portable Export ---

  app.get<{
    Params: { spaceDid: string };
    Querystring: { status?: string };
  }>('/api/v1/spaces/:spaceDid/post-comments', async (req, reply) => {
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

    const rawStatus = req.query?.status;
    const statusFilter: PostCommentStatus | undefined =
      rawStatus === 'pending' || rawStatus === 'approved' || rawStatus === 'rejected'
        ? rawStatus
        : undefined;

    const comments = controlDb
      .listPostCommentsForSpace(spaceDid, statusFilter)
      .map(serializePublicComment);

    return reply.code(200).send({ comments });
  });

  app.post<{ Params: { spaceDid: string; commentId: string } }>(
    '/api/v1/spaces/:spaceDid/post-comments/:commentId/moderate',
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = ModeratePostCommentSchema.safeParse(req.body);
      if (!parsed.success) {
        sendZodError(reply, parsed.error);
        return;
      }

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const commentId = decodeURIComponent(req.params.commentId);
      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Space not found for this account.',
        });
      }

      const updated = controlDb.moderatePostComment(spaceDid, commentId, parsed.data.status);
      if (!updated) {
        return reply.code(404).send({
          code: 'COMMENT_NOT_FOUND',
          message: 'Comment not found.',
        });
      }

      return reply.code(200).send({ comment: serializePublicComment(updated) });
    },
  );

  app.delete<{ Params: { spaceDid: string; commentId: string } }>(
    '/api/v1/spaces/:spaceDid/post-comments/:commentId',
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const spaceDid = decodeURIComponent(req.params.spaceDid);
      const commentId = decodeURIComponent(req.params.commentId);
      const space = controlDb.findSpaceByDid(spaceDid);
      if (!space || space.account_id !== auth.account.id || space.status !== 'active') {
        return reply.code(404).send({
          code: 'SPACE_NOT_FOUND',
          message: 'Space not found for this account.',
        });
      }

      const deleted = controlDb.deletePostComment(spaceDid, commentId);
      if (!deleted) {
        return reply.code(404).send({
          code: 'COMMENT_NOT_FOUND',
          message: 'Comment not found.',
        });
      }

      return reply.code(200).send({ ok: true });
    },
  );

  app.get<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/post-engagement/export',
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

      const likeCounts = Object.fromEntries(controlDb.listPostLikeCountsForSpace(spaceDid));
      const approvedComments = controlDb
        .listPostCommentsForSpace(spaceDid, 'approved', 5000)
        .map(serializePublicComment);

      return reply.code(200).send({
        version: 1,
        spaceDid,
        exportedAt: new Date().toISOString(),
        likeCounts,
        approvedComments,
      });
    },
  );
}
