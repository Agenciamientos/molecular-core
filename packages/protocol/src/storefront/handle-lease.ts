import { ed25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import type { Ed25519KeyPair } from '../identity/derivation.js';
import { decodeEd25519DidKey, isValidEd25519DidKey } from '../identity/did-key.js';
import { fromBase64Url, toBase64Url, utf8ToBytes } from '../utils/bytes.js';
import { canonicalJsonStringify } from '../utils/canonical-json.js';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const HandleLeaseKindSchema = z.enum(['pathed_free', 'vanity_subdomain']);
export type HandleLeaseKind = z.infer<typeof HandleLeaseKindSchema>;

export const HandleLeaseStatusSchema = z.enum(['reserved', 'active', 'grace', 'released']);
export type HandleLeaseStatus = z.infer<typeof HandleLeaseStatusSchema>;

export const SignedHandleLeasePayloadSchema = z.object({
  version: z.literal(1),
  handle: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/, {
      message: 'Handle must be 3-63 lowercase alphanumeric characters or hyphens.',
    }),
  domain: z.string().trim().toLowerCase().min(1).max(253),
  kind: HandleLeaseKindSchema,
  status: z.enum(['reserved', 'active', 'grace']),
  ownerDid: DidKeySchema,
  targetSpaceDid: DidKeySchema,
  issuedAt: z.string().datetime(),
  expiresAt: z.string().datetime().nullable(),
  issuerDid: DidKeySchema,
});
export type SignedHandleLeasePayload = z.infer<typeof SignedHandleLeasePayloadSchema>;

export const SignedHandleLeaseReceiptSchema = z.object({
  payload: SignedHandleLeasePayloadSchema,
  signature: z.string().min(1),
});
export type SignedHandleLeaseReceipt = z.infer<typeof SignedHandleLeaseReceiptSchema>;

export const ReservedHandleInfoSchema = z.object({
  handle: z.string().min(1),
  expiresAt: z.string().datetime(),
});
export type ReservedHandleInfo = z.infer<typeof ReservedHandleInfoSchema>;

export function buildHandleLeaseSigningBytes(payload: SignedHandleLeasePayload): Uint8Array {
  return utf8ToBytes(`molecular/handle-lease/v1:${canonicalJsonStringify(payload)}`);
}

/**
 * Signs a canonical handle lease receipt using the registry's Ed25519 keypair.
 * Produces an off-chain verifiable ownership/reservation proof compatible with
 * future ENS CCIP-Read (EIP-3668) or transferable subname gateways.
 */
export function signHandleLeaseReceipt(
  payload: Omit<SignedHandleLeasePayload, 'issuerDid'>,
  registryKeyPair: Ed25519KeyPair,
): SignedHandleLeaseReceipt {
  const fullPayload = SignedHandleLeasePayloadSchema.parse({
    ...payload,
    issuerDid: registryKeyPair.did,
  });
  const sig = ed25519.sign(buildHandleLeaseSigningBytes(fullPayload), registryKeyPair.privateKey);
  return {
    payload: fullPayload,
    signature: toBase64Url(sig),
  };
}

/**
 * Verifies the schema and Ed25519 signature of a handle lease receipt.
 * Optionally checks that `payload.issuerDid` matches an expected registry DID
 * and that the receipt has not expired as of `nowMs`.
 */
export function verifyHandleLeaseReceipt(
  receipt: unknown,
  options: { expectedIssuerDid?: string; nowMs?: number } = {},
): boolean {
  const parsed = SignedHandleLeaseReceiptSchema.safeParse(receipt);
  if (!parsed.success) {
    return false;
  }

  const { payload, signature } = parsed.data;
  if (options.expectedIssuerDid && payload.issuerDid !== options.expectedIssuerDid) {
    return false;
  }
  if (options.nowMs !== undefined && payload.expiresAt !== null) {
    const expMs = Date.parse(payload.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= options.nowMs) {
      return false;
    }
  }

  try {
    const pubKey = decodeEd25519DidKey(payload.issuerDid);
    const sigBytes = fromBase64Url(signature);
    return ed25519.verify(sigBytes, buildHandleLeaseSigningBytes(payload), pubKey);
  } catch {
    return false;
  }
}
