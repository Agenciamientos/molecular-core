import { base58 } from '@scure/base';

const DID_KEY_PREFIX = 'did:key:z';
const ED25519_MULTICODEC_PREFIX_0 = 0xed;
const ED25519_MULTICODEC_PREFIX_1 = 0x01;
const ED25519_PUBLIC_KEY_BYTES = 32;

/**
 * Encodes a 32-byte Ed25519 public key into a W3C did:key identifier
 * using multicodec (0xed01) and base58btc multibase ('z').
 */
export function encodeEd25519DidKey(publicKey: Uint8Array): string {
  if (publicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new RangeError(
      `Expected ${ED25519_PUBLIC_KEY_BYTES}-byte Ed25519 public key, received ${publicKey.length} bytes.`,
    );
  }

  const prefixed = new Uint8Array(2 + ED25519_PUBLIC_KEY_BYTES);
  prefixed[0] = ED25519_MULTICODEC_PREFIX_0;
  prefixed[1] = ED25519_MULTICODEC_PREFIX_1;
  prefixed.set(publicKey, 2);

  return `${DID_KEY_PREFIX}${base58.encode(prefixed)}`;
}

/**
 * Decodes an Ed25519 W3C did:key identifier back into its raw 32-byte public key.
 */
export function decodeEd25519DidKey(did: string): Uint8Array {
  if (!did.startsWith(DID_KEY_PREFIX)) {
    throw new Error(`Invalid Ed25519 did:key prefix: "${did}".`);
  }

  const encoded = did.slice(DID_KEY_PREFIX.length);
  const decoded = base58.decode(encoded);

  if (
    decoded.length !== 2 + ED25519_PUBLIC_KEY_BYTES ||
    decoded[0] !== ED25519_MULTICODEC_PREFIX_0 ||
    decoded[1] !== ED25519_MULTICODEC_PREFIX_1
  ) {
    throw new Error(`Unsupported or malformed Ed25519 multicodec in did:key: "${did}".`);
  }

  return decoded.slice(2);
}

export function isValidEd25519DidKey(did: string): boolean {
  try {
    decodeEd25519DidKey(did);
    return true;
  } catch {
    return false;
  }
}
