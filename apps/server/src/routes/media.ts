import crypto from 'node:crypto';

import {
  MediaDeleteRequestSchema,
  MediaUploadGrantRequestSchema,
} from '@molecular/shims';
import type { FastifyInstance } from 'fastify';

import { signUploadGrantToken, verifyUploadGrantToken } from '../auth/crypto.js';
import type { AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb } from '../db/control-plane.js';
import {
  LocalDiskObjectStorageAdapter,
  type ObjectStorageAdapter,
} from '../media/object-storage.js';
import { ALLOWED_PUBLIC_IMAGE_MIME_TYPES, processMediaUpload } from '../media/processor.js';
import { assertCoreHost, requireAuth, sendZodError } from './helpers.js';

const UPLOAD_GRANT_TTL_MS = 5 * 60 * 1000;

function spacePrefixHash(spaceDid: string): string {
  return crypto.createHash('sha256').update(spaceDid).digest('hex').slice(0, 24);
}

export function registerMediaRoutes(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    authService: AuthService;
    objectStorage: ObjectStorageAdapter;
  },
): void {
  const { config, controlDb, authService, objectStorage } = deps;

  app.post<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/media/upload-grant',
    {
      config: {
        rateLimit: {
          max: 40,
          timeWindow: '15 minutes',
        },
      },
    },
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = MediaUploadGrantRequestSchema.safeParse(req.body);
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

      const { contentType, sizeBytes, visibility } = parsed.data;
      if (sizeBytes > config.maxRawMediaUploadBytes) {
        return reply.code(413).send({
          code: 'MEDIA_TOO_LARGE',
          message: `Raw upload exceeds maximum allowed size (${config.maxRawMediaUploadBytes} bytes).`,
        });
      }

      if (visibility === 'public') {
        if (!ALLOWED_PUBLIC_IMAGE_MIME_TYPES.has(contentType.toLowerCase())) {
          return reply.code(415).send({
            code: 'UNSUPPORTED_MEDIA_TYPE',
            message: 'Public storefront uploads must be JPEG, PNG, WebP, or AVIF images.',
          });
        }
      } else if (!config.allowEncryptedBlobUploads && auth.account.plan_tier === 'free') {
        return reply.code(403).send({
          code: 'BINARY_UPLOADS_DISABLED',
          message: 'Arbitrary binary encrypted-blob uploads are not enabled on this tier.',
        });
      }

      const quota = controlDb.getAccountQuota(auth.account.id);
      if (!quota) {
        return reply.code(404).send({ code: 'ACCOUNT_NOT_FOUND', message: 'Account not found.' });
      }

      if (
        quota.s3UsedBytes >= quota.s3LimitBytes ||
        (visibility === 'encrypted-blob' && quota.s3UsedBytes + sizeBytes > quota.s3LimitBytes)
      ) {
        return reply.code(413).send({
          code: 'S3_QUOTA_EXCEEDED',
          message: 'Account media (S3) storage quota exceeded.',
          details: {
            s3UsedBytes: quota.s3UsedBytes,
            s3LimitBytes: quota.s3LimitBytes,
          },
        });
      }

      const grantId = `grt_${crypto.randomUUID()}`;
      const assetId = `ast_${crypto.randomUUID()}`;
      const ext = visibility === 'public' ? 'webp' : 'bin';
      const s3Key = `${spacePrefixHash(spaceDid)}/${assetId}.${ext}`;
      const cdnBase = config.cdnBaseUrl.replace(/\/+$/, '');
      const publicUrl = `${cdnBase}/${s3Key}`;
      const expiresAtMs = Date.now() + UPLOAD_GRANT_TTL_MS;
      const expiresAt = new Date(expiresAtMs).toISOString();

      controlDb.createMediaUploadGrant({
        grant_id: grantId,
        space_did: spaceDid,
        account_id: auth.account.id,
        asset_id: assetId,
        s3_key: s3Key,
        public_url: publicUrl,
        expected_content_type: contentType.toLowerCase(),
        max_bytes: Math.min(sizeBytes + 4096, config.maxRawMediaUploadBytes),
        visibility,
        expires_at: expiresAt,
      });

      const signedToken = signUploadGrantToken(grantId, expiresAtMs, config.vaultKek);
      const base = config.publicBaseUrl.replace(/\/+$/, '');
      const uploadUrl = `${base}/api/v1/media/upload/${signedToken}`;

      return reply.code(201).send({
        uploadUrl,
        publicUrl,
        expiresAt,
      });
    },
  );

  // Scoped binary parser plugin so raw image/binary PUTs do not affect JSON routes
  app.register(async (binaryScope) => {
    binaryScope.addContentTypeParser(
      ['image/jpeg', 'image/png', 'image/webp', 'image/avif', 'application/octet-stream'],
      { parseAs: 'buffer', bodyLimit: config.maxRawMediaUploadBytes },
      (_req, body, done) => {
        done(null, body);
      },
    );

    binaryScope.put<{ Params: { token: string } }>(
      '/api/v1/media/upload/:token',
      {
        bodyLimit: config.maxRawMediaUploadBytes,
        config: {
          rateLimit: {
            max: 40,
            timeWindow: '15 minutes',
          },
        },
      },
      async (req, reply) => {
        if (!assertCoreHost(req, reply, config, controlDb)) return;

        // 1. Verify HMAC signature & expiration BEFORE any DB lookup
        const verified = verifyUploadGrantToken(req.params.token, config.vaultKek);
        if (!verified.ok) {
          return reply.code(401).send({
            code: 'INVALID_UPLOAD_GRANT',
            message: verified.reason,
          });
        }

        const grant = controlDb.findMediaUploadGrant(verified.grantId);
        if (!grant || grant.consumed_at !== null || Date.parse(grant.expires_at) <= Date.now()) {
          return reply.code(401).send({
            code: 'INVALID_UPLOAD_GRANT',
            message: 'Upload grant not found, expired, or already used.',
          });
        }

        if (!Buffer.isBuffer(req.body) || req.body.byteLength === 0) {
          return reply.code(400).send({
            code: 'EMPTY_UPLOAD',
            message: 'Binary upload body is required.',
          });
        }

        if (req.body.byteLength > grant.max_bytes) {
          return reply.code(413).send({
            code: 'MEDIA_TOO_LARGE',
            message: 'Uploaded body exceeds granted byte limit.',
          });
        }

        const rawBytes = new Uint8Array(
          req.body.buffer,
          req.body.byteOffset,
          req.body.byteLength,
        );

        let processed;
        try {
          processed = await processMediaUpload({
            rawBytes,
            visibility: grant.visibility,
          });
        } catch (err) {
          return reply.code(400).send({
            code: 'INVALID_MEDIA',
            message: err instanceof Error ? err.message : 'Media validation failed.',
          });
        }

        // Pre-check quota before pushing object to S3/B2
        const quotaBefore = controlDb.getAccountQuota(grant.account_id);
        if (!quotaBefore || quotaBefore.s3UsedBytes + processed.bytes.byteLength > quotaBefore.s3LimitBytes) {
          return reply.code(413).send({
            code: 'S3_QUOTA_EXCEEDED',
            message: 'Processed asset exceeds remaining S3 media quota.',
          });
        }

        await objectStorage.putObject({
          key: grant.s3_key,
          bytes: processed.bytes,
          contentType: processed.contentType,
        });

        const committed = controlDb.commitMediaUpload({
          grantId: grant.grant_id,
          contentType: processed.contentType,
          finalSizeBytes: processed.bytes.byteLength,
        });

        if (!committed.ok) {
          // Roll back S3 object if concurrent commit violated quota or single-use constraint
          await objectStorage.deleteObject(grant.s3_key).catch(() => {});
          return reply.code(409).send({
            code: 'UPLOAD_COMMIT_FAILED',
            message: committed.reason,
          });
        }

        return reply.code(200).send({
          assetId: grant.asset_id,
          publicUrl: grant.public_url,
          contentType: processed.contentType,
          sizeBytes: processed.bytes.byteLength,
          s3UsedBytes: committed.s3UsedBytes,
          s3LimitBytes: committed.s3LimitBytes,
        });
      },
    );
  });

  app.delete<{ Params: { spaceDid: string } }>(
    '/api/v1/spaces/:spaceDid/media',
    async (req, reply) => {
      if (!assertCoreHost(req, reply, config, controlDb)) return;
      const auth = requireAuth(req, reply, authService);
      if (!auth) return;

      const parsed = MediaDeleteRequestSchema.safeParse(req.body);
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

      const asset = controlDb.findMediaAssetByPublicUrl(spaceDid, parsed.data.publicUrl);
      if (!asset) {
        return reply.code(404).send({
          code: 'ASSET_NOT_FOUND',
          message: 'Media asset not found for this Space.',
        });
      }

      await objectStorage.deleteObject(asset.s3_key);
      controlDb.deleteMediaAsset(spaceDid, asset.id);
      const quota = controlDb.getAccountQuota(auth.account.id)!;

      return reply.code(200).send({
        deleted: true,
        s3UsedBytes: quota.s3UsedBytes,
        s3LimitBytes: quota.s3LimitBytes,
      });
    },
  );

  if (objectStorage instanceof LocalDiskObjectStorageAdapter) {
    app.get<{ Params: { '*': string } }>('/media/*', async (req, reply) => {
      const key = req.params['*'];
      if (!key) {
        return reply.code(404).send({ code: 'NOT_FOUND', message: 'Asset not found.' });
      }
      try {
        const bytes = await objectStorage.readObject(key);
        if (!bytes) {
          return reply.code(404).send({ code: 'NOT_FOUND', message: 'Asset not found.' });
        }
        const contentType = key.endsWith('.webp') ? 'image/webp' : 'application/octet-stream';
        return reply
          .code(200)
          .header('Content-Type', contentType)
          .header('Cache-Control', 'public, max-age=31536000, immutable')
          .send(Buffer.from(bytes));
      } catch {
        return reply.code(400).send({ code: 'INVALID_KEY', message: 'Invalid media key.' });
      }
    });
  }
}
