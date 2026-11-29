import crypto from 'node:crypto';

export function sha256Hex(value: string | Uint8Array): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function randomOpaqueToken(byteLength = 32): string {
  return crypto.randomBytes(byteLength).toString('base64url');
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export interface EnvelopeEncryptedBlob {
  envelopeKeyId: string;
  wrappedDek: string;
  vaultIv: string;
  vaultCiphertext: string;
}

/**
 * Envelope-encrypts a plaintext secret using a random per-record AES-256-GCM DEK,
 * then wraps the DEK using the server Master KEK (AES-256-GCM) with AAD bound to `accountId`.
 */
export function envelopeEncrypt(
  plaintextUtf8: string,
  kek: Uint8Array,
  envelopeKeyId: string,
  accountId: string,
): EnvelopeEncryptedBlob {
  if (kek.byteLength !== 32) {
    throw new Error('Server KEK must be exactly 32 bytes.');
  }

  const dek = crypto.randomBytes(32);
  const dataIv = crypto.randomBytes(12);
  const dataAad = Buffer.from(`molecular/vault-data/v1:${accountId}`);

  const dataCipher = crypto.createCipheriv('aes-256-gcm', dek, dataIv);
  dataCipher.setAAD(dataAad);
  const encryptedData = Buffer.concat([
    dataCipher.update(Buffer.from(plaintextUtf8, 'utf8')),
    dataCipher.final(),
  ]);
  const dataTag = dataCipher.getAuthTag();

  const wrapIv = crypto.randomBytes(12);
  const wrapAad = Buffer.from(`molecular/vault-dek/v1:${envelopeKeyId}:${accountId}`);
  const wrapCipher = crypto.createCipheriv('aes-256-gcm', kek, wrapIv);
  wrapCipher.setAAD(wrapAad);
  const encryptedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
  const wrapTag = wrapCipher.getAuthTag();

  return {
    envelopeKeyId,
    wrappedDek: Buffer.concat([wrapIv, wrapTag, encryptedDek]).toString('base64url'),
    vaultIv: dataIv.toString('base64url'),
    vaultCiphertext: Buffer.concat([dataTag, encryptedData]).toString('base64url'),
  };
}

/**
 * Unwraps the DEK with the server Master KEK and decrypts an envelope-encrypted vault blob.
 */
export function envelopeDecrypt(
  blob: EnvelopeEncryptedBlob,
  kek: Uint8Array,
  accountId: string,
): string {
  if (kek.byteLength !== 32) {
    throw new Error('Server KEK must be exactly 32 bytes.');
  }

  const wrappedRaw = Buffer.from(blob.wrappedDek, 'base64url');
  if (wrappedRaw.length < 12 + 16 + 32) {
    throw new Error('Corrupt wrapped DEK.');
  }
  const wrapIv = wrappedRaw.subarray(0, 12);
  const wrapTag = wrappedRaw.subarray(12, 28);
  const encryptedDek = wrappedRaw.subarray(28);

  const wrapAad = Buffer.from(`molecular/vault-dek/v1:${blob.envelopeKeyId}:${accountId}`);
  const wrapDecipher = crypto.createDecipheriv('aes-256-gcm', kek, wrapIv);
  wrapDecipher.setAAD(wrapAad);
  wrapDecipher.setAuthTag(wrapTag);
  const dek = Buffer.concat([wrapDecipher.update(encryptedDek), wrapDecipher.final()]);

  const dataIv = Buffer.from(blob.vaultIv, 'base64url');
  const ctRaw = Buffer.from(blob.vaultCiphertext, 'base64url');
  if (ctRaw.length < 16) {
    throw new Error('Corrupt vault ciphertext.');
  }
  const dataTag = ctRaw.subarray(0, 16);
  const encryptedData = ctRaw.subarray(16);

  const dataAad = Buffer.from(`molecular/vault-data/v1:${accountId}`);
  const dataDecipher = crypto.createDecipheriv('aes-256-gcm', dek, dataIv);
  dataDecipher.setAAD(dataAad);
  dataDecipher.setAuthTag(dataTag);
  const plaintext = Buffer.concat([
    dataDecipher.update(encryptedData),
    dataDecipher.final(),
  ]);

  return plaintext.toString('utf8');
}

/**
 * Signs a short-lived media upload grant token (`grantId.expiresUnixMs.hmac`).
 */
export function signUploadGrantToken(
  grantId: string,
  expiresAtMs: number,
  secretKey: Uint8Array,
): string {
  const payload = `${grantId}.${expiresAtMs}`;
  const mac = crypto
    .createHmac('sha256', secretKey)
    .update(`molecular/media-grant/v1:${payload}`)
    .digest('base64url');
  return `${payload}.${mac}`;
}

/**
 * Verifies an upload grant token's signature and expiration BEFORE any DB lookup.
 */
export function verifyUploadGrantToken(
  token: string,
  secretKey: Uint8Array,
  nowMs: number = Date.now(),
): { ok: true; grantId: string; expiresAtMs: number } | { ok: false; reason: string } {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return { ok: false, reason: 'Malformed upload grant token.' };
  }
  const [grantId, expRaw, providedMac] = parts;
  if (!grantId || !expRaw || !providedMac) {
    return { ok: false, reason: 'Incomplete upload grant token.' };
  }

  const expiresAtMs = Number(expRaw);
  if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= nowMs) {
    return { ok: false, reason: 'Upload grant token expired.' };
  }

  const expectedMac = crypto
    .createHmac('sha256', secretKey)
    .update(`molecular/media-grant/v1:${grantId}.${expRaw}`)
    .digest('base64url');

  if (!timingSafeEqualString(providedMac, expectedMac)) {
    return { ok: false, reason: 'Invalid upload grant signature.' };
  }

  return { ok: true, grantId, expiresAtMs };
}
