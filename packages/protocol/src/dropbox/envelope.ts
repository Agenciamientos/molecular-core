import { z } from 'zod';

import { isValidEd25519DidKey } from '../identity/did-key.js';

/** Strict 16 KB ciphertext cap on public Drop-Box ingress (Spec 03 §2.2). */
export const MAX_DROPBOX_CIPHERTEXT_BYTES = 16 * 1024;

export const DROPBOX_HPKE_ALG = 'HPKE-X25519-SHA256-AES256GCM' as const;

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

/**
 * Outer blind envelope visible to HTTP dead-drop relays or P2P transport.
 * Intentionally omits appId and schema so the relay remains app-agnostic.
 */
export const DropBoxEnvelopeSchema = z.object({
  version: z.literal(1),
  alg: z.literal(DROPBOX_HPKE_ALG),
  spaceDid: DidKeySchema,
  enc: z.string().min(1),
  ciphertext: z.string().min(1),
  submittedAt: z.string().datetime(),
});
export type DropBoxEnvelope = z.infer<typeof DropBoxEnvelopeSchema>;

/**
 * Inner decrypted payload routed client-side to the target installed app (Spec 03 §2.3).
 */
export const DropBoxInnerPayloadSchema = z.object({
  appId: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
  schema: z.string().url(),
  senderDid: DidKeySchema.nullable().default(null),
  replyTo: z.record(z.string(), z.unknown()).optional(),
  body: z.record(z.string(), z.unknown()),
});
export type DropBoxInnerPayload = z.infer<typeof DropBoxInnerPayloadSchema>;
