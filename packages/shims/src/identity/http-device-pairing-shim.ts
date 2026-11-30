import {
  bytesToUtf8,
  fromBase64Url,
  openDropBoxEnvelope,
  randomBytes,
  sealDropBoxEnvelope,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';

import type { ShimHttpClient } from '../http/client.js';
import {
  type DevicePairingBundle,
  DevicePairingBundleSchema,
  type DevicePairingRequest,
  DevicePairingRequestSchema,
  type PinEncryptedPairingPayload,
  PinEncryptedPairingPayloadSchema,
  PollDevicePairingResponseSchema,
  PublishDevicePairingResponseSchema,
} from '../wire/schemas.js';

export const DEVICE_PAIRING_SCHEMA_URI = 'https://molecular.spec/v1/device-pairing-bundle';
const DEFAULT_PAIRING_PBKDF2_ITERATIONS = 310_000;

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export function normalizePairingPin(rawPin: string): string {
  return rawPin.replace(/[\s-]+/g, '').trim();
}

export function generatePairingPin(): string {
  const bytes = randomBytes(4);
  const num =
    ((bytes[0]! << 24) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>> 0;
  return String(num % 1_000_000).padStart(6, '0');
}

function pairingPinAad(pairingToken: string, targetDeviceDid: string): Uint8Array {
  return utf8ToBytes(`molecular/device-pairing/v1:${pairingToken}:${targetDeviceDid}`);
}

async function derivePairingPinKey(
  pin: string,
  salt: Uint8Array,
  iterations: number,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(utf8ToBytes(pin)),
    'PBKDF2',
    false,
    ['deriveKey'],
  );

  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(salt),
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usage,
  );
}

export async function encryptPairingBundleWithPin(options: {
  bundle: DevicePairingBundle;
  pin: string;
  pairingToken: string;
  targetDeviceDid: string;
  iterations?: number;
}): Promise<PinEncryptedPairingPayload> {
  const normalizedPin = normalizePairingPin(options.pin);
  if (normalizedPin.length !== 6 || !/^\d{6}$/.test(normalizedPin)) {
    throw new Error('Pairing PIN must be a 6-digit code.');
  }
  const validated = DevicePairingBundleSchema.parse(options.bundle);
  const iterations = options.iterations ?? DEFAULT_PAIRING_PBKDF2_ITERATIONS;
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await derivePairingPinKey(normalizedPin, salt, iterations, ['encrypt']);
  const ciphertext = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(
          pairingPinAad(options.pairingToken, options.targetDeviceDid),
        ),
      },
      key,
      toArrayBuffer(utf8ToBytes(JSON.stringify(validated))),
    ),
  );

  return PinEncryptedPairingPayloadSchema.parse({
    kdf: 'PBKDF2-SHA256',
    iterations,
    salt: toBase64Url(salt),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(ciphertext),
  });
}

export async function decryptPairingBundleWithPin(options: {
  payload: PinEncryptedPairingPayload;
  pin: string;
  pairingToken: string;
  targetDeviceDid: string;
}): Promise<DevicePairingBundle> {
  const normalizedPin = normalizePairingPin(options.pin);
  const parsed = PinEncryptedPairingPayloadSchema.parse(options.payload);
  const salt = fromBase64Url(parsed.salt);
  const iv = fromBase64Url(parsed.iv);
  const ciphertext = fromBase64Url(parsed.ciphertext);
  const key = await derivePairingPinKey(normalizedPin, salt, parsed.iterations, ['decrypt']);

  const plaintext = new Uint8Array(
    await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(
          pairingPinAad(options.pairingToken, options.targetDeviceDid),
        ),
      },
      key,
      toArrayBuffer(ciphertext),
    ),
  );

  return DevicePairingBundleSchema.parse(JSON.parse(bytesToUtf8(plaintext)));
}

/**
 * Encodes a DevicePairingRequest into a URL-safe base64url code (for QR fragments or copy-paste).
 */
export function encodePairingRequestCode(request: DevicePairingRequest): string {
  const validated = DevicePairingRequestSchema.parse(request);
  return toBase64Url(utf8ToBytes(JSON.stringify(validated)));
}

/**
 * Parses a pairing request from either a full URL (`...#pair=<code...>`),
 * a `#pair=<code...>` fragment, or a raw base64url code string.
 */
export function parsePairingRequestCode(rawInput: string): DevicePairingRequest {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Pairing code is empty.');
  }

  let encoded = trimmed;
  const hashIndex = trimmed.indexOf('#pair=');
  if (hashIndex !== -1) {
    encoded = trimmed.slice(hashIndex + '#pair='.length).split('&')[0] ?? '';
  } else if (trimmed.startsWith('pair=')) {
    encoded = trimmed.slice('pair='.length).split('&')[0] ?? '';
  }

  const jsonBytes = fromBase64Url(encoded.trim());
  const parsed: unknown = JSON.parse(bytesToUtf8(jsonBytes));
  return DevicePairingRequestSchema.parse(parsed);
}

export interface HttpDevicePairingShimOptions {
  http: ShimHttpClient;
}

/**
 * Zero-knowledge transient multi-device pairing handoff client (Stage 6.4a).
 * Double-encrypts operational device keys with PBKDF2(6-digit PIN) + HPKE(newDeviceX25519)
 * so the helper server only sees SHA-256(pairingToken) and opaque ciphertext.
 */
export class HttpDevicePairingShim {
  private readonly http: ShimHttpClient;

  constructor(options: HttpDevicePairingShimOptions) {
    this.http = options.http;
  }

  public async publishPairingBundle(options: {
    request: DevicePairingRequest;
    pin: string;
    bundle: DevicePairingBundle;
    senderDid: string;
    ttlSeconds?: number;
  }): Promise<{ ok: true; expiresAt: string }> {
    const validatedReq = DevicePairingRequestSchema.parse(options.request);
    const pinEncrypted = await encryptPairingBundleWithPin({
      bundle: options.bundle,
      pin: options.pin,
      pairingToken: validatedReq.t,
      targetDeviceDid: validatedReq.d,
    });

    const recipientX25519PublicKey = fromBase64Url(validatedReq.x);
    const encryptedBundle = await sealDropBoxEnvelope({
      spaceDid: options.bundle.spaceDid,
      recipientX25519PublicKey,
      payload: {
        appId: 'device-pairing',
        schema: DEVICE_PAIRING_SCHEMA_URI,
        senderDid: options.senderDid,
        body: pinEncrypted,
      },
    });

    return this.http.requestJson(
      'POST',
      '/api/v1/device-pairing',
      PublishDevicePairingResponseSchema,
      {
        body: {
          pairingToken: validatedReq.t,
          spaceDid: options.bundle.spaceDid,
          encryptedBundle,
          ...(options.ttlSeconds ? { ttlSeconds: options.ttlSeconds } : {}),
        },
      },
    );
  }

  public async pollPairingBundle(options: {
    pairingToken: string;
    pin: string;
    targetDeviceDid: string;
    deviceX25519PrivateKey: Uint8Array;
  }): Promise<
    { status: 'pending' } | { status: 'ready'; bundle: DevicePairingBundle; expiresAt: string }
  > {
    const res = await this.http.requestJson(
      'GET',
      `/api/v1/device-pairing/${encodeURIComponent(options.pairingToken)}`,
      PollDevicePairingResponseSchema,
      { authenticated: false },
    );

    if (res.status === 'pending') {
      return { status: 'pending' };
    }

    const opened = await openDropBoxEnvelope({
      envelope: res.encryptedBundle,
      expectedSpaceDid: res.encryptedBundle.spaceDid,
      recipientX25519PrivateKey: options.deviceX25519PrivateKey,
    });

    if (opened.appId !== 'device-pairing' || opened.schema !== DEVICE_PAIRING_SCHEMA_URI) {
      throw new Error('Unexpected device pairing payload schema.');
    }

    const pinPayload = PinEncryptedPairingPayloadSchema.parse(opened.body);
    const bundle = await decryptPairingBundleWithPin({
      payload: pinPayload,
      pin: options.pin,
      pairingToken: options.pairingToken,
      targetDeviceDid: options.targetDeviceDid,
    });

    if (bundle.spaceDid !== res.encryptedBundle.spaceDid) {
      throw new Error('Device pairing bundle spaceDid mismatch.');
    }

    return {
      status: 'ready',
      bundle,
      expiresAt: res.expiresAt,
    };
  }
}
