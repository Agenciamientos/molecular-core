import { describe, expect, it } from 'vitest';

import {
  generateEd25519KeyPair,
  signHandleLeaseReceipt,
  verifyHandleLeaseReceipt,
} from '../src/index.js';

describe('Signed Handle Lease Receipts', () => {
  it('signs and verifies a valid lease receipt and rejects tampering, wrong issuer, or expiry', () => {
    const registryKey = generateEd25519KeyPair();
    const otherRegistryKey = generateEd25519KeyPair();
    const ownerKey = generateEd25519KeyPair();
    const spaceKey = generateEd25519KeyPair();

    const issuedAt = '2026-11-30T00:00:00.000Z';
    const expiresAt = '2026-12-30T00:00:00.000Z';

    const receipt = signHandleLeaseReceipt(
      {
        version: 1,
        handle: 'cedar',
        domain: 'sites.pubmol.online',
        kind: 'vanity_subdomain',
        status: 'reserved',
        ownerDid: ownerKey.did,
        targetSpaceDid: spaceKey.did,
        issuedAt,
        expiresAt,
      },
      registryKey,
    );

    expect(receipt.payload.issuerDid).toBe(registryKey.did);
    expect(verifyHandleLeaseReceipt(receipt)).toBe(true);
    expect(
      verifyHandleLeaseReceipt(receipt, {
        expectedIssuerDid: registryKey.did,
        nowMs: Date.parse('2026-12-15T00:00:00.000Z'),
      }),
    ).toBe(true);

    // Wrong expected issuer fails
    expect(
      verifyHandleLeaseReceipt(receipt, {
        expectedIssuerDid: otherRegistryKey.did,
      }),
    ).toBe(false);

    // Expired receipt fails when nowMs >= expiresAt
    expect(
      verifyHandleLeaseReceipt(receipt, {
        nowMs: Date.parse('2026-12-30T00:00:00.000Z'),
      }),
    ).toBe(false);

    // Tampered payload fails signature verification
    const tampered = {
      ...receipt,
      payload: {
        ...receipt.payload,
        handle: 'stolen',
      },
    };
    expect(verifyHandleLeaseReceipt(tampered)).toBe(false);
  });
});
