import {
  deriveRootManifestEncryptionKey,
  deriveRootManifestSigningKey,
  type Ed25519KeyPair,
  type IdentityShim,
  isValidRootMnemonic,
  mnemonicToRootSeed,
  type UnlockedIdentity,
} from '@molecular/protocol';
import { ed25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import type { ShimHttpClient } from '../http/client.js';
import {
  CustodyMagicLinkResponseSchema,
  CustodyVerifyResponseSchema,
} from '../wire/schemas.js';
import { unwrapMnemonicWithPin, wrapMnemonicWithPin } from './pin-vault.js';

export type CustodyVerifyResult = z.infer<typeof CustodyVerifyResponseSchema>;

export class RecoveryPinRequiredError extends Error {
  public readonly verified: CustodyVerifyResult;

  constructor(verified: CustodyVerifyResult) {
    super('Recovery vault is PIN-protected; provide your Recovery PIN to unlock.');
    this.name = 'RecoveryPinRequiredError';
    this.verified = verified;
  }
}

export interface CustodialUnlockCredentials {
  email: string;
  magicToken: string;
  /** Required only if the account's recovery vault has an additional client-side PIN wrap. */
  pin?: string;
}

export interface CustodialIdentityShimOptions {
  httpClient: ShimHttpClient;
}

const RevokeResponseSchema = z.object({
  revoked: z.literal(true),
  revokedAt: z.string().datetime(),
});

const SaveVaultResponseSchema = z.object({
  saved: z.literal(true),
  pinProtected: z.boolean(),
});

/**
 * Optional, removable Web 2 Custodial / Recovery IdentityShim (ADR-001 & Spec 04 §3.1).
 * Enables email magic-link onboarding and Safari 7-day eviction recovery while preserving
 * mnemonic export and clean self-custody revocation.
 */
export class CustodialIdentityShim implements IdentityShim {
  public readonly mode = 'custodial' as const;

  private readonly httpClient: ShimHttpClient;
  private mnemonic: string | null = null;
  private rootSeed: Uint8Array | null = null;
  private signingKey: Ed25519KeyPair | null = null;
  private custodialDid: string | null = null;
  private sessionToken: string | null = null;
  private accountId: string | null = null;

  constructor(options: CustodialIdentityShimOptions) {
    this.httpClient = options.httpClient;
  }

  public async isAuthenticated(): Promise<boolean> {
    return this.sessionToken !== null && this.rootSeed !== null;
  }

  public getSessionToken(): string | null {
    return this.sessionToken;
  }

  public getAccountId(): string | null {
    return this.accountId;
  }

  public getCustodialDid(): string | null {
    return this.custodialDid;
  }

  public getRootSeed(): Uint8Array {
    if (!this.rootSeed) {
      throw new Error('CustodialIdentityShim is locked.');
    }
    return this.rootSeed.slice();
  }

  /**
   * Requests an email magic link from the helper server.
   */
  public async requestMagicLink(
    email: string,
    options?: { locale?: string },
  ): Promise<{ sent: true; expiresAt: string }> {
    return this.httpClient.requestJson(
      'POST',
      '/api/v1/custody/magic-link',
      CustodyMagicLinkResponseSchema,
      {
        body: {
          email,
          ...(options?.locale ? { locale: options.locale } : {}),
        },
        authenticated: false,
      },
    );
  }

  /**
   * Verifies a magic link token, establishes an authenticated session, and unlocks
   * the user's custodial or PIN-wrapped recovery vault.
   */
  public async unlock(credentials?: CustodialUnlockCredentials): Promise<UnlockedIdentity> {
    if (!credentials?.email || !credentials?.magicToken) {
      throw new Error('Custodial unlock requires { email, magicToken } credentials.');
    }

    const verified = await this.httpClient.requestJson(
      'POST',
      '/api/v1/custody/verify',
      CustodyVerifyResponseSchema,
      {
        body: {
          email: credentials.email,
          magicToken: credentials.magicToken,
        },
        authenticated: false,
      },
    );

    if (verified.pinWrappedVault) {
      if (!credentials.pin) {
        throw new RecoveryPinRequiredError(verified);
      }
      return this.unlockWithVerifiedVault(verified, credentials.pin);
    }

    if (!verified.mnemonic) {
      throw new Error('Server returned neither a custodial mnemonic nor a PIN-wrapped vault.');
    }

    return this.finishUnlock(verified, verified.mnemonic);
  }

  /**
   * Completes unlock for an already-verified magic-link response whose recovery vault
   * requires a client-side Recovery PIN (avoids consuming a second magic link).
   */
  public async unlockWithVerifiedVault(
    verified: CustodyVerifyResult,
    pin: string,
  ): Promise<UnlockedIdentity> {
    if (!verified.pinWrappedVault) {
      throw new Error('Verified response does not contain a PIN-wrapped recovery vault.');
    }
    const mnemonic = await unwrapMnemonicWithPin(verified.pinWrappedVault, pin);
    return this.finishUnlock(verified, mnemonic);
  }

  private async finishUnlock(
    verified: CustodyVerifyResult,
    mnemonic: string,
  ): Promise<UnlockedIdentity> {
    if (!isValidRootMnemonic(mnemonic)) {
      throw new Error('Unwrapped recovery vault did not contain a valid BIP-39 mnemonic.');
    }

    const rootSeed = await mnemonicToRootSeed(mnemonic);
    const signingKey = await deriveRootManifestSigningKey(rootSeed);

    this.mnemonic = mnemonic;
    this.rootSeed = rootSeed;
    this.signingKey = signingKey;
    this.custodialDid = verified.custodialDid;
    this.sessionToken = verified.token;
    this.accountId = verified.accountId;
    this.httpClient.setToken(verified.token);

    return {
      deviceDid: signingKey.did,
      sign: async (payload: Uint8Array) => ed25519.sign(payload, signingKey.privateKey),
      getRootManifestKey: () => deriveRootManifestEncryptionKey(rootSeed),
    };
  }

  /**
   * Restores an already-unlocked custodial session from local browser storage on page reload.
   */
  public async restoreSession(options: {
    mnemonic: string;
    token: string;
  }): Promise<UnlockedIdentity> {
    if (!isValidRootMnemonic(options.mnemonic)) {
      throw new Error('Stored custodial mnemonic is invalid.');
    }
    const rootSeed = await mnemonicToRootSeed(options.mnemonic);
    const signingKey = await deriveRootManifestSigningKey(rootSeed);

    this.mnemonic = options.mnemonic;
    this.rootSeed = rootSeed;
    this.signingKey = signingKey;
    this.sessionToken = options.token;
    this.httpClient.setToken(options.token);

    return {
      deviceDid: signingKey.did,
      sign: async (payload: Uint8Array) => ed25519.sign(payload, signingKey.privateKey),
      getRootManifestKey: () => deriveRootManifestEncryptionKey(rootSeed),
    };
  }

  /**
   * Upgrades the recovery vault to client-side PIN/passphrase wrapping so the server
   * can no longer read the raw mnemonic even with the server KEK.
   */
  public async enablePinProtection(pin: string): Promise<{ saved: true; pinProtected: boolean }> {
    if (!this.mnemonic) {
      throw new Error('Unlock CustodialIdentityShim before enabling PIN protection.');
    }
    const pinWrappedVault = await wrapMnemonicWithPin(this.mnemonic, pin);
    return this.httpClient.requestJson(
      'POST',
      '/api/v1/custody/vault',
      SaveVaultResponseSchema,
      {
        body: { pinWrappedVault },
      },
    );
  }

  /**
   * Shreds the custodial recovery vault on the helper server after the user has
   * upgraded their Space(s) to self-custody (revoking custodial_did in /_meta/control).
   */
  public async revokeCustody(): Promise<{ revoked: true; revokedAt: string }> {
    return this.httpClient.requestJson('POST', '/api/v1/custody/revoke', RevokeResponseSchema, {
      body: {},
    });
  }

  public async exportMnemonic(): Promise<string> {
    if (!this.mnemonic) {
      throw new Error('CustodialIdentityShim is locked.');
    }
    return this.mnemonic;
  }

  public async lock(): Promise<void> {
    this.mnemonic = null;
    this.rootSeed = null;
    this.signingKey = null;
    this.custodialDid = null;
    this.sessionToken = null;
    this.accountId = null;
    this.httpClient.setToken(null);
  }
}
