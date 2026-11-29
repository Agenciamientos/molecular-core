import {
  createRootMnemonic,
  deriveBillingAuthKey,
  deriveRootManifestEncryptionKey,
  deriveRootManifestSigningKey,
  type Ed25519KeyPair,
  type IdentityShim,
  isValidRootMnemonic,
  mnemonicToRootSeed,
  toBase64Url,
  type UnlockedIdentity,
} from '@molecular/protocol';
import { ed25519 } from '@noble/curves/ed25519';

import type { ShimHttpClient } from '../http/client.js';
import {
  AuthChallengeResponseSchema,
  AuthVerifyResponseSchema,
  buildAuthChallengeMessage,
} from '../wire/schemas.js';

export interface SeedStorageAdapter {
  getMnemonic(): Promise<string | null>;
  setMnemonic(mnemonic: string): Promise<void>;
  clearMnemonic(): Promise<void>;
}

export class MemorySeedStorage implements SeedStorageAdapter {
  private mnemonic: string | null;

  constructor(initialMnemonic: string | null = null) {
    this.mnemonic = initialMnemonic;
  }

  public async getMnemonic(): Promise<string | null> {
    return this.mnemonic;
  }

  public async setMnemonic(mnemonic: string): Promise<void> {
    this.mnemonic = mnemonic;
  }

  public async clearMnemonic(): Promise<void> {
    this.mnemonic = null;
  }
}

export interface SovereignUnlockCredentials {
  /** Import an existing 24-word BIP-39 mnemonic instead of generating a new one. */
  mnemonic?: string;
}

export interface SovereignIdentityShimOptions {
  storage?: SeedStorageAdapter;
  httpClient?: ShimHttpClient;
}

/**
 * Self-sovereign local IdentityShim (Spec 01 & Spec 04).
 * Generates or restores a BIP-39 root seed locally and authenticates to the helper
 * server strictly via Ed25519 challenge-response using the derived `billing-auth` key.
 */
export class SovereignIdentityShim implements IdentityShim {
  public readonly mode = 'sovereign-local' as const;

  private readonly storage: SeedStorageAdapter;
  private readonly httpClient?: ShimHttpClient;
  private mnemonic: string | null = null;
  private rootSeed: Uint8Array | null = null;
  private billingKey: Ed25519KeyPair | null = null;
  private manifestSigningKey: Ed25519KeyPair | null = null;
  private sessionToken: string | null = null;
  private accountId: string | null = null;

  constructor(options: SovereignIdentityShimOptions = {}) {
    this.storage = options.storage ?? new MemorySeedStorage();
    this.httpClient = options.httpClient;
  }

  public async isAuthenticated(): Promise<boolean> {
    return this.rootSeed !== null && this.manifestSigningKey !== null;
  }

  public getSessionToken(): string | null {
    return this.sessionToken;
  }

  public getAccountId(): string | null {
    return this.accountId;
  }

  public getRootSeed(): Uint8Array {
    if (!this.rootSeed) {
      throw new Error('SovereignIdentityShim is locked.');
    }
    return this.rootSeed.slice();
  }

  public getBillingKeyPair(): Ed25519KeyPair {
    if (!this.billingKey) {
      throw new Error('SovereignIdentityShim is locked.');
    }
    return this.billingKey;
  }

  public async unlock(credentials?: SovereignUnlockCredentials): Promise<UnlockedIdentity> {
    let mnemonic = credentials?.mnemonic?.trim() ?? (await this.storage.getMnemonic());

    if (mnemonic) {
      if (!isValidRootMnemonic(mnemonic)) {
        throw new Error('Invalid BIP-39 root mnemonic.');
      }
      await this.storage.setMnemonic(mnemonic);
    } else {
      mnemonic = createRootMnemonic();
      await this.storage.setMnemonic(mnemonic);
    }

    const rootSeed = await mnemonicToRootSeed(mnemonic);
    const billingKey = await deriveBillingAuthKey(rootSeed);
    const manifestSigningKey = await deriveRootManifestSigningKey(rootSeed);

    this.mnemonic = mnemonic;
    this.rootSeed = rootSeed;
    this.billingKey = billingKey;
    this.manifestSigningKey = manifestSigningKey;

    if (this.httpClient) {
      await this.authenticateWithServer(this.httpClient);
    }

    return {
      deviceDid: manifestSigningKey.did,
      sign: async (payload: Uint8Array) => ed25519.sign(payload, manifestSigningKey.privateKey),
      getRootManifestKey: () => deriveRootManifestEncryptionKey(rootSeed),
    };
  }

  /**
   * Executes challenge-response authentication against the helper server using the
   * unlinkable `billing-auth` Ed25519 key (Spec 01 §3).
   */
  public async authenticateWithServer(httpClient: ShimHttpClient): Promise<{
    token: string;
    accountId: string;
    authDid: string;
    expiresAt: string;
  }> {
    if (!this.billingKey) {
      throw new Error('Unlock SovereignIdentityShim before authenticating with the server.');
    }

    const challenge = await httpClient.requestJson(
      'POST',
      '/api/v1/auth/challenge',
      AuthChallengeResponseSchema,
      {
        body: { authDid: this.billingKey.did },
        authenticated: false,
      },
    );

    const message = buildAuthChallengeMessage(challenge.nonce, challenge.origin);
    const signature = toBase64Url(ed25519.sign(message, this.billingKey.privateKey));

    const verified = await httpClient.requestJson(
      'POST',
      '/api/v1/auth/verify',
      AuthVerifyResponseSchema,
      {
        body: {
          authDid: this.billingKey.did,
          nonce: challenge.nonce,
          signature,
        },
        authenticated: false,
      },
    );

    this.sessionToken = verified.token;
    this.accountId = verified.accountId;
    httpClient.setToken(verified.token);

    return {
      token: verified.token,
      accountId: verified.accountId,
      authDid: verified.authDid,
      expiresAt: verified.expiresAt,
    };
  }

  public async exportMnemonic(): Promise<string> {
    if (!this.mnemonic) {
      throw new Error('SovereignIdentityShim is locked.');
    }
    return this.mnemonic;
  }

  public async lock(): Promise<void> {
    this.mnemonic = null;
    this.rootSeed = null;
    this.billingKey = null;
    this.manifestSigningKey = null;
    this.sessionToken = null;
    this.accountId = null;
    this.httpClient?.setToken(null);
  }
}
