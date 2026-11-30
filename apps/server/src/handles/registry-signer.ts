import crypto from 'node:crypto';

import {
  type Ed25519KeyPair,
  encodeEd25519DidKey,
  type SignedHandleLeaseReceipt,
  signHandleLeaseReceipt,
} from '@molecular/protocol';
import { ed25519 } from '@noble/curves/ed25519';

import type { HandleLeaseRow } from '../db/control-plane.js';

export const RESERVED_SUBDOMAINS = new Set([
  'www',
  'app',
  'api',
  'sync',
  'cdn',
  'admin',
  'mail',
  'smtp',
  'static',
  'assets',
  'status',
  'docs',
  'help',
  'support',
  'sites',
  'auth',
  'billing',
]);

/**
 * Deterministic Ed25519 signer for the server's Handle Registry.
 * Derives a dedicated signing key from `vaultKek` + `storefrontDomain` via HKDF-SHA256
 * so every issued handle reservation or active lease carries an off-chain verifiable
 * signature compatible with future ENS CCIP-Read (EIP-3668) or transferable subnames.
 */
export class HandleRegistrySigner {
  public readonly domain: string;
  public readonly issuerDid: string;
  private readonly keyPair: Ed25519KeyPair;

  constructor(vaultKek: Uint8Array, storefrontDomain: string) {
    this.domain = storefrontDomain.toLowerCase();
    const seed = new Uint8Array(
      crypto.hkdfSync(
        'sha256',
        vaultKek,
        Buffer.from('molecular/handle-registry-key/v1', 'utf8'),
        Buffer.from(this.domain, 'utf8'),
        32,
      ),
    );
    const publicKey = ed25519.getPublicKey(seed);
    const did = encodeEd25519DidKey(publicKey);
    this.issuerDid = did;
    this.keyPair = { did, publicKey, privateKey: seed };
  }

  public signLease(row: HandleLeaseRow): SignedHandleLeaseReceipt {
    if (row.status === 'released') {
      throw new Error(`Cannot sign a released handle lease ("${row.handle}").`);
    }
    return signHandleLeaseReceipt(
      {
        version: 1,
        handle: row.handle,
        domain: this.domain,
        kind: row.kind,
        status: row.status,
        ownerDid: row.owner_did,
        targetSpaceDid: row.target_space_did,
        issuedAt: row.issued_at,
        expiresAt: row.expires_at,
      },
      this.keyPair,
    );
  }
}
