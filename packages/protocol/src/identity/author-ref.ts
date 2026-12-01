import { z } from 'zod';

import { SafeHttpsUrlSchema } from '../storefront/site-schema.js';
import { isValidEd25519DidKey } from './did-key.js';

const DidKeySchema = z.string().refine(isValidEd25519DidKey, {
  message: 'Invalid Ed25519 did:key.',
});

export const HandleSlugSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/, {
    message: 'Handle must contain lowercase alphanumeric characters or hyphens.',
  });

/**
 * Portable, optional author/sender attribution primitive attached to posts, comments,
 * encrypted mail, chat messages, and control-log views.
 * Keeps cryptographic identity (`did`) separate from human-readable handle & Space links.
 */
export const AuthorRefSchema = z.object({
  /** Cryptographic signer Ed25519 did:key. */
  did: DidKeySchema,
  /** Author's personal Homestead Space DID (enables Space-to-Space contact/mail). */
  spaceDid: DidKeySchema.optional(),
  /** Author's claimed public handle without leading "@", e.g. "ana" or "ana-k9p2". */
  handle: HandleSlugSchema.optional(),
  /** Friendly display name, e.g. "Ana Studio". */
  displayName: z.string().trim().min(1).max(80).optional(),
  /** Base64url X25519 Drop-Box public key for direct encrypted mail. */
  dropboxPubKey: z.string().min(1).max(128).optional(),
  /** Direct public storefront URL (supports custom domains and pathed/vanity handles). */
  storefrontUrl: SafeHttpsUrlSchema.optional(),
});

export type AuthorRef = z.infer<typeof AuthorRefSchema>;

export function formatShortDid(did: string): string {
  if (did.length <= 20) {
    return did;
  }
  return `${did.slice(0, 14)}…${did.slice(-4)}`;
}

export function formatAuthorHandle(
  author?: Partial<AuthorRef> | null,
  fallbackName?: string | null,
  fallbackDid?: string | null,
): string {
  if (author?.handle) {
    return `@${author.handle}`;
  }
  if (author?.displayName) {
    return author.displayName;
  }
  if (fallbackName && fallbackName.trim().length > 0) {
    return fallbackName.trim();
  }
  const did = author?.did ?? fallbackDid;
  if (did) {
    return formatShortDid(did);
  }
  return 'Anonymous';
}
