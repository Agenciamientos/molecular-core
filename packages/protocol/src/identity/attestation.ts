import { ed25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import { fromBase64Url, toBase64Url } from '../utils/bytes.js';
import { canonicalJsonBytes } from '../utils/canonical-json.js';
import type { Ed25519KeyPair } from './derivation.js';
import { decodeEd25519DidKey, isValidEd25519DidKey } from './did-key.js';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const PersonaLinkAttestationSchema = z.object({
  type: z.literal('molecular/persona-link/v1'),
  subject: DidKeySchema,
  linked: DidKeySchema,
  issuedAt: z.string().datetime(),
  signatures: z.object({
    subject: z.string().min(1),
    linked: z.string().min(1),
  }),
});

export type PersonaLinkAttestation = z.infer<typeof PersonaLinkAttestationSchema>;

function attestationSigningPayload(claim: {
  type: 'molecular/persona-link/v1';
  subject: string;
  linked: string;
  issuedAt: string;
}): Uint8Array {
  return canonicalJsonBytes({
    type: claim.type,
    subject: claim.subject,
    linked: claim.linked,
    issuedAt: claim.issuedAt,
  });
}

/**
 * Creates a bidirectional cross-signed attestation proving two Personas
 * voluntarily acknowledge shared control (Spec 01 §6).
 */
export function createPersonaLinkAttestation(
  subjectKeyPair: Ed25519KeyPair,
  linkedKeyPair: Ed25519KeyPair,
  issuedAt: string = new Date().toISOString(),
): PersonaLinkAttestation {
  if (subjectKeyPair.did === linkedKeyPair.did) {
    throw new Error('Cannot create a persona-link attestation for the same DID.');
  }

  const unsigned = {
    type: 'molecular/persona-link/v1' as const,
    subject: subjectKeyPair.did,
    linked: linkedKeyPair.did,
    issuedAt,
  };

  const payload = attestationSigningPayload(unsigned);
  const subjectSig = ed25519.sign(payload, subjectKeyPair.privateKey);
  const linkedSig = ed25519.sign(payload, linkedKeyPair.privateKey);

  return {
    ...unsigned,
    signatures: {
      subject: toBase64Url(subjectSig),
      linked: toBase64Url(linkedSig),
    },
  };
}

/**
 * Verifies both Ed25519 signatures on a bidirectional persona-link attestation.
 */
export function verifyPersonaLinkAttestation(attestation: unknown): boolean {
  const parsed = PersonaLinkAttestationSchema.safeParse(attestation);
  if (!parsed.success) {
    return false;
  }

  const data = parsed.data;
  if (data.subject === data.linked) {
    return false;
  }

  try {
    const payload = attestationSigningPayload(data);
    const subjectPub = decodeEd25519DidKey(data.subject);
    const linkedPub = decodeEd25519DidKey(data.linked);
    const subjectSig = fromBase64Url(data.signatures.subject);
    const linkedSig = fromBase64Url(data.signatures.linked);

    return (
      ed25519.verify(subjectSig, payload, subjectPub) &&
      ed25519.verify(linkedSig, payload, linkedPub)
    );
  } catch {
    return false;
  }
}
