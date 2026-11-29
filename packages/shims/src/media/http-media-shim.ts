import type { MediaShim, MediaUploadGrant } from '@molecular/protocol';
import { z } from 'zod';

import type { ShimHttpClient } from '../http/client.js';
import {
  MediaUploadCompleteResponseSchema,
  MediaUploadGrantResponseSchema,
} from '../wire/schemas.js';

export interface HttpMediaShimOptions {
  httpClient: ShimHttpClient;
}

const DeleteResponseSchema = z.object({
  deleted: z.literal(true),
  s3UsedBytes: z.number().int().nonnegative(),
  s3LimitBytes: z.number().int().positive(),
});

/**
 * S3 / Backblaze B2 media upload broker client implementing MediaShim (Spec 04 §3.4).
 */
export class HttpMediaShim implements MediaShim {
  private readonly httpClient: ShimHttpClient;

  constructor(options: HttpMediaShimOptions) {
    this.httpClient = options.httpClient;
  }

  public async requestUpload(
    spaceDid: string,
    meta: { contentType: string; sizeBytes: number; visibility?: 'public' | 'encrypted-blob' },
  ): Promise<MediaUploadGrant> {
    return this.httpClient.requestJson(
      'POST',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/media/upload-grant`,
      MediaUploadGrantResponseSchema,
      {
        body: {
          contentType: meta.contentType,
          sizeBytes: meta.sizeBytes,
          visibility: meta.visibility ?? 'public',
        },
      },
    );
  }

  /**
   * Two-step convenience upload: requests a short-lived upload grant and PUTs the payload.
   */
  public async uploadAsset(
    spaceDid: string,
    bytes: Uint8Array,
    contentType: string,
    visibility: 'public' | 'encrypted-blob' = 'public',
  ) {
    const grant = await this.requestUpload(spaceDid, {
      contentType,
      sizeBytes: bytes.byteLength,
      visibility,
    });

    return this.httpClient.requestBinary(
      'PUT',
      grant.uploadUrl,
      bytes,
      contentType,
      MediaUploadCompleteResponseSchema,
    );
  }

  public async deleteAsset(spaceDid: string, publicUrl: string): Promise<void> {
    await this.httpClient.requestJson(
      'DELETE',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/media`,
      DeleteResponseSchema,
      {
        body: { publicUrl },
      },
    );
  }
}
