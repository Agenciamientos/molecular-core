import {
  decryptRootManifest,
  encryptRootManifest,
  type RootManifest,
} from '@molecular/protocol';

import type { ShimHttpClient } from '../http/client.js';
import {
  GetRootManifestResponseSchema,
  PutRootManifestResponseSchema,
} from '../wire/schemas.js';

export interface SyncedRootManifest {
  manifest: RootManifest;
  revision: number;
  updatedAt: string;
}

export interface HttpRootManifestShimOptions {
  http: ShimHttpClient;
}

/**
 * Client adapter for blind-seeded, E2EE RootManifest synchronization (Spec 01 §5).
 * Encryption and decryption happen strictly on the client using the root-derived AES-256-GCM key.
 */
export class HttpRootManifestShim {
  private readonly http: ShimHttpClient;

  constructor(options: HttpRootManifestShimOptions) {
    this.http = options.http;
  }

  public async pull(encryptionKey: Uint8Array): Promise<SyncedRootManifest | null> {
    const parsed = await this.http.requestJson(
      'GET',
      '/api/v1/account/manifest',
      GetRootManifestResponseSchema,
    );
    if (!parsed.manifest) {
      return null;
    }

    const manifest = await decryptRootManifest(parsed.manifest.encryptedManifest, encryptionKey);
    return {
      manifest,
      revision: parsed.manifest.revision,
      updatedAt: parsed.manifest.updatedAt,
    };
  }

  public async push(
    manifest: RootManifest,
    encryptionKey: Uint8Array,
    expectedRevision: number,
  ): Promise<{ revision: number; updatedAt: string }> {
    const encryptedManifest = await encryptRootManifest(manifest, encryptionKey);
    return this.http.requestJson(
      'PUT',
      '/api/v1/account/manifest',
      PutRootManifestResponseSchema,
      {
        body: {
          expectedRevision,
          encryptedManifest,
        },
      },
    );
  }
}
