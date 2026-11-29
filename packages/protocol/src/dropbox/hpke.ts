import { Aes256Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from '@hpke/core';

import { isValidEd25519DidKey } from '../identity/did-key.js';
import {
  bytesToUtf8,
  fromBase64Url,
  toArrayBuffer,
  toBase64Url,
  utf8ToBytes,
} from '../utils/bytes.js';
import {
  DROPBOX_HPKE_ALG,
  type DropBoxEnvelope,
  DropBoxEnvelopeSchema,
  type DropBoxInnerPayload,
  DropBoxInnerPayloadSchema,
  MAX_DROPBOX_CIPHERTEXT_BYTES,
} from './envelope.js';

const hpkeSuite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

function dropboxInfoBytes(spaceDid: string): ArrayBuffer {
  return toArrayBuffer(utf8ToBytes(`molecular/dropbox/v1:${spaceDid}`));
}

/**
 * Encrypts an app-routed payload into a blind RFC 9180 HPKE Drop-Box envelope
 * bound cryptographically to the target spaceDid (Spec 03 §2).
 */
export async function sealDropBoxEnvelope(params: {
  spaceDid: string;
  recipientX25519PublicKey: Uint8Array;
  payload: DropBoxInnerPayload;
  submittedAt?: string;
}): Promise<DropBoxEnvelope> {
  if (!isValidEd25519DidKey(params.spaceDid)) {
    throw new Error(`Invalid target spaceDid: "${params.spaceDid}".`);
  }

  const validatedPayload = DropBoxInnerPayloadSchema.parse(params.payload);
  const plaintext = utf8ToBytes(JSON.stringify(validatedPayload));
  if (plaintext.byteLength > MAX_DROPBOX_CIPHERTEXT_BYTES) {
    throw new RangeError(
      `Drop-Box payload exceeds maximum allowed size (${MAX_DROPBOX_CIPHERTEXT_BYTES} bytes).`,
    );
  }

  const recipientPublicKey = await hpkeSuite.kem.deserializePublicKey(
    toArrayBuffer(params.recipientX25519PublicKey),
  );

  const { ct, enc } = await hpkeSuite.seal(
    {
      recipientPublicKey,
      info: dropboxInfoBytes(params.spaceDid),
    },
    toArrayBuffer(plaintext),
  );

  const ciphertextBytes = new Uint8Array(ct);
  if (ciphertextBytes.byteLength > MAX_DROPBOX_CIPHERTEXT_BYTES) {
    throw new RangeError(
      `Drop-Box ciphertext (${ciphertextBytes.byteLength} bytes) exceeds ${MAX_DROPBOX_CIPHERTEXT_BYTES}-byte limit.`,
    );
  }

  return DropBoxEnvelopeSchema.parse({
    version: 1,
    alg: DROPBOX_HPKE_ALG,
    spaceDid: params.spaceDid,
    enc: toBase64Url(new Uint8Array(enc)),
    ciphertext: toBase64Url(ciphertextBytes),
    submittedAt: params.submittedAt ?? new Date().toISOString(),
  });
}

/**
 * Decrypts and validates an incoming RFC 9180 HPKE Drop-Box envelope.
 * Enforces schema, target spaceDid binding, and the 16 KB size cap before decrypting.
 */
export async function openDropBoxEnvelope(params: {
  envelope: unknown;
  expectedSpaceDid: string;
  recipientX25519PrivateKey: Uint8Array;
}): Promise<DropBoxInnerPayload> {
  const envelope = DropBoxEnvelopeSchema.parse(params.envelope);

  // Enforce space binding and ciphertext size cap BEFORE decryption
  if (envelope.spaceDid !== params.expectedSpaceDid) {
    throw new Error('Drop-Box envelope spaceDid does not match expected Space.');
  }

  const ciphertextBytes = fromBase64Url(envelope.ciphertext);
  if (ciphertextBytes.byteLength > MAX_DROPBOX_CIPHERTEXT_BYTES) {
    throw new RangeError(
      `Drop-Box ciphertext exceeds ${MAX_DROPBOX_CIPHERTEXT_BYTES}-byte maximum.`,
    );
  }

  const encBytes = fromBase64Url(envelope.enc);
  const recipientKey = await hpkeSuite.kem.deserializePrivateKey(
    toArrayBuffer(params.recipientX25519PrivateKey),
  );

  const plaintextBuf = await hpkeSuite.open(
    {
      recipientKey,
      enc: toArrayBuffer(encBytes),
      info: dropboxInfoBytes(params.expectedSpaceDid),
    },
    toArrayBuffer(ciphertextBytes),
  );

  const parsed: unknown = JSON.parse(bytesToUtf8(new Uint8Array(plaintextBuf)));
  return DropBoxInnerPayloadSchema.parse(parsed);
}
