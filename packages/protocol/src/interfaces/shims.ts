import type { DropBoxEnvelope } from '../dropbox/envelope.js';
import type { SyncTransport } from './space-store.js';

/**
 * Removable Web 2 helper shim contracts (Spec 04).
 * UI and core application logic depend solely on these interfaces so server helpers
 * can be progressively swapped out for native P2P runtimes.
 */

export type IdentityShimMode =
  | 'custodial'
  | 'passkey-vault'
  | 'sovereign-local'
  | 'native-runtime';

export interface UnlockedIdentity {
  deviceDid: string;
  sign(payload: Uint8Array): Promise<Uint8Array>;
  getRootManifestKey(): Promise<Uint8Array>;
}

export interface IdentityShim {
  readonly mode: IdentityShimMode;
  isAuthenticated(): Promise<boolean>;
  unlock(credentials?: unknown): Promise<UnlockedIdentity>;
  exportMnemonic?(): Promise<string>;
  lock(): Promise<void>;
}

export type PlanTier = 'free' | 'starter' | 'pro';

export interface QuotaStatus {
  planTier: PlanTier;
  nvmeUsedBytes: number;
  nvmeLimitBytes: number;
  s3UsedBytes: number;
  s3LimitBytes: number;
}

export interface RelaySyncShim {
  connect(spaceDids: string[]): Promise<SyncTransport>;
  disconnect(): Promise<void>;
  getQuotaStatus(): Promise<QuotaStatus>;
  requestServerPrune(spaceDid: string, prefix?: string): Promise<{ reclaimedBytes: number }>;
}

export interface BufferedDropBoxItem {
  id: string;
  envelope: DropBoxEnvelope;
  receivedAt: string;
}

export interface WebPushSubscriptionPayload {
  endpoint: string;
  expirationTime?: number | null;
  keys: {
    p256dh: string;
    auth: string;
  };
}

export interface DropBoxShim {
  pullPending(spaceDid: string): Promise<BufferedDropBoxItem[]>;
  acknowledge(spaceDid: string, itemId: string): Promise<void>;
  registerWebPush(spaceDid: string, subscription: WebPushSubscriptionPayload): Promise<void>;
}

export interface MediaUploadGrant {
  uploadUrl: string;
  publicUrl: string;
  expiresAt: string;
}

export interface MediaShim {
  requestUpload(
    spaceDid: string,
    meta: { contentType: string; sizeBytes: number },
  ): Promise<MediaUploadGrant>;
  deleteAsset(spaceDid: string, publicUrl: string): Promise<void>;
}
