import { describe, expect, it } from 'vitest';

import {
  DROPBOX_HPKE_ALG,
  MAX_DROPBOX_CIPHERTEXT_BYTES,
} from '../src/dropbox/envelope.js';
import { openDropBoxEnvelope, sealDropBoxEnvelope } from '../src/dropbox/hpke.js';
import { generateEd25519KeyPair, generateX25519KeyPair } from '../src/identity/derivation.js';

describe('Spec 03 — Generic Encrypted Drop-Box (RFC 9180 HPKE)', () => {
  it('seals and opens blind Drop-Box envelopes for arbitrary apps', async () => {
    const space = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const bookingPayload = {
      appId: 'appointments',
      schema: 'https://molecular.spec/apps/appointments/booking-request/v1',
      senderDid: null,
      replyTo: { email: 'ana@example.com' },
      body: {
        serviceId: 'svc-checkup',
        requestedStart: '2026-12-01T15:00:00Z',
        durationMinutes: 30,
        customerName: 'Ana López',
      },
    };

    const envelope = await sealDropBoxEnvelope({
      spaceDid: space.did,
      recipientX25519PublicKey: dropboxKey.publicKey,
      payload: bookingPayload,
    });

    // Outer envelope stays completely blind to appId/schema
    expect(envelope.alg).toBe(DROPBOX_HPKE_ALG);
    expect(envelope.spaceDid).toBe(space.did);
    expect('appId' in envelope).toBe(false);

    const opened = await openDropBoxEnvelope({
      envelope,
      expectedSpaceDid: space.did,
      recipientX25519PrivateKey: dropboxKey.privateKey,
    });

    expect(opened).toEqual(bookingPayload);
  });

  it('prevents cross-Space replay via HPKE info domain separation and rejects wrong keys', async () => {
    const spaceA = generateEd25519KeyPair();
    const spaceB = generateEd25519KeyPair();
    const dropboxKeyA = generateX25519KeyPair();
    const dropboxKeyB = generateX25519KeyPair();

    const envelope = await sealDropBoxEnvelope({
      spaceDid: spaceA.did,
      recipientX25519PublicKey: dropboxKeyA.publicKey,
      payload: {
        appId: 'chess',
        schema: 'https://molecular.spec/apps/chess/move/v1',
        senderDid: null,
        body: { move: 'e2e4' },
      },
    });

    // Re-addressing outer spaceDid to Space B must fail HPKE open
    const replayed = { ...envelope, spaceDid: spaceB.did };
    await expect(
      openDropBoxEnvelope({
        envelope: replayed,
        expectedSpaceDid: spaceB.did,
        recipientX25519PrivateKey: dropboxKeyA.privateKey,
      }),
    ).rejects.toThrow();

    // Wrong private key must fail
    await expect(
      openDropBoxEnvelope({
        envelope,
        expectedSpaceDid: spaceA.did,
        recipientX25519PrivateKey: dropboxKeyB.privateKey,
      }),
    ).rejects.toThrow();
  });

  it('enforces the 16 KB Drop-Box payload cap', async () => {
    const space = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    await expect(
      sealDropBoxEnvelope({
        spaceDid: space.did,
        recipientX25519PublicKey: dropboxKey.publicKey,
        payload: {
          appId: 'contact',
          schema: 'https://molecular.spec/apps/contact/message/v1',
          senderDid: null,
          body: { message: 'x'.repeat(MAX_DROPBOX_CIPHERTEXT_BYTES + 100) },
        },
      }),
    ).rejects.toThrow(/exceeds maximum allowed size/);
  });
});
