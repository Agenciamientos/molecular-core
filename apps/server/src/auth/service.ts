import {
  createRootMnemonic,
  decodeEd25519DidKey,
  deriveBillingAuthKey,
  deriveRootManifestSigningKey,
  fromBase64Url,
  isValidRootMnemonic,
  mnemonicToRootSeed,
} from '@molecular/protocol';
import {
  buildAuthChallengeMessage,
  type PinWrappedVault,
  PinWrappedVaultSchema,
} from '@molecular/shims';
import { ed25519 } from '@noble/curves/ed25519';

import type { ServerConfig } from '../config.js';
import type { AccountRow, ControlPlaneDb } from '../db/control-plane.js';
import {
  envelopeDecrypt,
  envelopeEncrypt,
  randomOpaqueToken,
  sha256Hex,
  timingSafeEqualString,
} from './crypto.js';

export interface MagicLinkMessage {
  email: string;
  magicToken: string;
  expiresAt: string;
  locale?: string;
}

export interface Mailer {
  sendMagicLink(message: MagicLinkMessage): Promise<void>;
}

/**
 * In-memory / console Mailer useful for local development and automated testing.
 */
export class MemoryMailer implements Mailer {
  public readonly sent: MagicLinkMessage[] = [];

  public async sendMagicLink(message: MagicLinkMessage): Promise<void> {
    this.sent.push(message);
  }
}

export interface AuthenticatedContext {
  tokenHash: string;
  account: AccountRow;
  authDid: string;
  mode: 'sovereign' | 'custodial';
}

const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const MAGIC_LINK_TTL_MS = 15 * 60 * 1000;

export class AuthService {
  private readonly db: ControlPlaneDb;
  private readonly config: ServerConfig;
  private readonly mailer: Mailer;

  constructor(options: { db: ControlPlaneDb; config: ServerConfig; mailer?: Mailer }) {
    this.db = options.db;
    this.config = options.config;
    this.mailer = options.mailer ?? new MemoryMailer();
  }

  // --- Sovereign Challenge-Response Auth ---

  public issueChallenge(authDid: string): { nonce: string; origin: string; expiresAt: string } {
    const nonce = randomOpaqueToken(24);
    const origin = this.config.coreDomain;
    const expiresAt = new Date(Date.now() + CHALLENGE_TTL_MS).toISOString();

    this.db.createAuthChallenge({ nonce, authDid, origin, expiresAt });
    return { nonce, origin, expiresAt };
  }

  public verifyChallenge(options: {
    authDid: string;
    nonce: string;
    signature: string;
  }):
    | {
        ok: true;
        token: string;
        accountId: string;
        authDid: string;
        mode: 'sovereign';
        expiresAt: string;
      }
    | { ok: false; status: number; code: string; message: string } {
    // 1. Atomically consume challenge and verify expiry + signature BEFORE account lookup/creation
    const challenge = this.db.consumeAuthChallenge(options.nonce, options.authDid);
    if (!challenge) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_CHALLENGE',
        message: 'Authentication challenge not found or already used.',
      };
    }

    if (Date.parse(challenge.expires_at) <= Date.now()) {
      return {
        ok: false,
        status: 401,
        code: 'CHALLENGE_EXPIRED',
        message: 'Authentication challenge has expired.',
      };
    }

    let sigBytes: Uint8Array;
    let pubKeyBytes: Uint8Array;
    try {
      sigBytes = fromBase64Url(options.signature);
      pubKeyBytes = decodeEd25519DidKey(options.authDid);
    } catch {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_SIGNATURE',
        message: 'Malformed signature or DID.',
      };
    }

    const message = buildAuthChallengeMessage(challenge.nonce, challenge.origin);
    if (sigBytes.length !== 64 || !ed25519.verify(sigBytes, message, pubKeyBytes)) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_SIGNATURE',
        message: 'Ed25519 challenge signature verification failed.',
      };
    }

    // 2. Signature valid -> create/load account & check suspension/blocklist
    const account = this.db.createOrGetAccountByAuthDid({
      authDid: options.authDid,
      nvmeLimitBytes: this.config.defaultFreeNvmeBytes,
      s3LimitBytes: this.config.defaultFreeS3Bytes,
    });

    if (account.status !== 'active' || this.db.isBlocked('account_id', account.id)) {
      return {
        ok: false,
        status: 403,
        code: 'ACCOUNT_SUSPENDED',
        message: 'Account is suspended or blocked.',
      };
    }

    const session = this.issueSession(account.id, account.auth_did, 'sovereign');
    return {
      ok: true,
      token: session.token,
      accountId: account.id,
      authDid: account.auth_did,
      mode: 'sovereign',
      expiresAt: session.expiresAt,
    };
  }

  // --- Custodial / Recovery Shim Auth ---

  public async requestMagicLink(
    rawEmail: string,
    options?: { locale?: string },
  ): Promise<{ sent: true; expiresAt: string }> {
    const email = rawEmail.trim().toLowerCase();
    let account = this.db.findAccountByEmail(email);

    if (!account) {
      // Provision initial custodial root seed (envelope-encrypted at rest)
      const mnemonic = createRootMnemonic();
      const rootSeed = await mnemonicToRootSeed(mnemonic);
      const billingKey = await deriveBillingAuthKey(rootSeed);
      const custodialSigningKey = await deriveRootManifestSigningKey(rootSeed);

      account = this.db.createOrGetAccountByAuthDid({
        authDid: billingKey.did,
        email,
        nvmeLimitBytes: this.config.defaultFreeNvmeBytes,
        s3LimitBytes: this.config.defaultFreeS3Bytes,
      });

      const encrypted = envelopeEncrypt(
        mnemonic,
        this.config.vaultKek,
        this.config.vaultKeyId,
        account.id,
      );

      this.db.upsertCustodialVault({
        accountId: account.id,
        custodialDid: custodialSigningKey.did,
        envelopeKeyId: encrypted.envelopeKeyId,
        wrappedDek: encrypted.wrappedDek,
        vaultIv: encrypted.vaultIv,
        vaultCiphertext: encrypted.vaultCiphertext,
      });
    }

    const vault = this.db.findCustodialVault(account.id);
    if (!vault || vault.revoked_at !== null) {
      // Do not leak revocation details via magic-link endpoint; still return generic timing
      const expiresAt = new Date(Date.now() + MAGIC_LINK_TTL_MS).toISOString();
      return { sent: true, expiresAt };
    }

    const magicToken = randomOpaqueToken(24);
    const expiresAt = new Date(Date.now() + MAGIC_LINK_TTL_MS).toISOString();
    this.db.setMagicLinkToken(account.id, sha256Hex(magicToken), expiresAt);
    await this.mailer.sendMagicLink({
      email,
      magicToken,
      expiresAt,
      ...(options?.locale ? { locale: options.locale } : {}),
    });

    return { sent: true, expiresAt };
  }

  public verifyMagicLink(options: {
    email: string;
    magicToken: string;
  }):
    | {
        ok: true;
        token: string;
        accountId: string;
        authDid: string;
        custodialDid: string;
        expiresAt: string;
        mnemonic?: string;
        pinWrappedVault?: PinWrappedVault;
      }
    | { ok: false; status: number; code: string; message: string } {
    const email = options.email.trim().toLowerCase();
    const account = this.db.findAccountByEmail(email);
    if (!account) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_MAGIC_LINK',
        message: 'Invalid or expired magic link.',
      };
    }

    const vault = this.db.findCustodialVault(account.id);
    if (
      !vault ||
      vault.revoked_at !== null ||
      !vault.magic_token_hash ||
      !vault.magic_token_expires_at
    ) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_MAGIC_LINK',
        message: 'Invalid or expired magic link.',
      };
    }

    // Check expiration and token hash BEFORE issuing session or decrypting vault
    if (Date.parse(vault.magic_token_expires_at) <= Date.now()) {
      this.db.clearMagicLinkToken(account.id);
      return {
        ok: false,
        status: 401,
        code: 'MAGIC_LINK_EXPIRED',
        message: 'Magic link has expired.',
      };
    }

    const providedHash = sha256Hex(options.magicToken);
    if (!timingSafeEqualString(providedHash, vault.magic_token_hash)) {
      return {
        ok: false,
        status: 401,
        code: 'INVALID_MAGIC_LINK',
        message: 'Invalid or expired magic link.',
      };
    }

    // Single-use magic link consumption
    this.db.clearMagicLinkToken(account.id);

    if (account.status !== 'active' || this.db.isBlocked('account_id', account.id)) {
      return {
        ok: false,
        status: 403,
        code: 'ACCOUNT_SUSPENDED',
        message: 'Account is suspended or blocked.',
      };
    }

    const session = this.issueSession(account.id, account.auth_did, 'custodial');

    if (vault.pin_wrapped_vault_json) {
      const pinWrappedVault = PinWrappedVaultSchema.parse(JSON.parse(vault.pin_wrapped_vault_json));
      return {
        ok: true,
        token: session.token,
        accountId: account.id,
        authDid: account.auth_did,
        custodialDid: vault.custodial_did,
        expiresAt: session.expiresAt,
        pinWrappedVault,
      };
    }

    const mnemonic = envelopeDecrypt(
      {
        envelopeKeyId: vault.envelope_key_id,
        wrappedDek: vault.wrapped_dek,
        vaultIv: vault.vault_iv,
        vaultCiphertext: vault.vault_ciphertext,
      },
      this.config.vaultKek,
      account.id,
    );

    return {
      ok: true,
      token: session.token,
      accountId: account.id,
      authDid: account.auth_did,
      custodialDid: vault.custodial_did,
      expiresAt: session.expiresAt,
      mnemonic,
    };
  }

  public saveRecoveryVault(
    accountId: string,
    payload: { mnemonic?: string; pinWrappedVault?: PinWrappedVault },
  ): { saved: true; pinProtected: boolean } {
    const vault = this.db.findCustodialVault(accountId);
    if (!vault || vault.revoked_at !== null) {
      throw new Error('No active custodial vault exists for this account.');
    }

    if (payload.pinWrappedVault) {
      const validated = PinWrappedVaultSchema.parse(payload.pinWrappedVault);
      this.db.setPinWrappedVault(accountId, JSON.stringify(validated));
      return { saved: true, pinProtected: true };
    }

    if (payload.mnemonic) {
      if (!isValidRootMnemonic(payload.mnemonic)) {
        throw new Error('Invalid BIP-39 mnemonic.');
      }
      const encrypted = envelopeEncrypt(
        payload.mnemonic,
        this.config.vaultKek,
        this.config.vaultKeyId,
        accountId,
      );
      this.db.upsertCustodialVault({
        accountId,
        custodialDid: vault.custodial_did,
        envelopeKeyId: encrypted.envelopeKeyId,
        wrappedDek: encrypted.wrappedDek,
        vaultIv: encrypted.vaultIv,
        vaultCiphertext: encrypted.vaultCiphertext,
        pinWrappedVaultJson: null,
      });
      return { saved: true, pinProtected: false };
    }

    throw new Error('Either mnemonic or pinWrappedVault must be provided.');
  }

  public revokeCustody(accountId: string): { revoked: true; revokedAt: string } {
    const revokedAt = new Date().toISOString();
    this.db.revokeCustodialVault(accountId, revokedAt);
    this.db.writeAuditLog({
      actor: accountId,
      action: 'custody.revoke',
      targetType: 'account',
      targetId: accountId,
      metadata: { revokedAt },
    });
    return { revoked: true, revokedAt };
  }

  // --- Bearer Session Management ---

  private issueSession(
    accountId: string,
    authDid: string,
    mode: 'sovereign' | 'custodial',
  ): { token: string; expiresAt: string } {
    const token = randomOpaqueToken(32);
    const tokenHash = sha256Hex(token);
    const expiresAt = new Date(Date.now() + this.config.sessionTtlSeconds * 1000).toISOString();

    this.db.createSession({ tokenHash, accountId, authDid, mode, expiresAt });
    return { token, expiresAt };
  }

  /**
   * Validates a Bearer session token. Always checks format & session expiration BEFORE
   * returning account state.
   */
  public verifyBearerToken(rawToken: string | undefined): AuthenticatedContext | null {
    if (!rawToken || rawToken.length < 16) {
      return null;
    }

    const tokenHash = sha256Hex(rawToken);
    const session = this.db.findSessionByTokenHash(tokenHash);
    if (!session) {
      return null;
    }

    if (Date.parse(session.expires_at) <= Date.now()) {
      this.db.deleteSession(tokenHash);
      return null;
    }

    const account = this.db.findAccountById(session.account_id);
    if (!account || account.status !== 'active' || this.db.isBlocked('account_id', account.id)) {
      return null;
    }

    return {
      tokenHash,
      account,
      authDid: session.auth_did,
      mode: session.mode,
    };
  }
}
