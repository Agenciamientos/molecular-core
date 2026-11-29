import {
  type BufferedDropBoxItem,
  type DropBoxEnvelope,
  DropBoxEnvelopeSchema,
  type DropBoxShim,
  type Ed25519KeyPair,
  toBase64Url,
  type WebPushSubscriptionPayload,
} from '@molecular/protocol';
import { ed25519 } from '@noble/curves/ed25519';
import { z } from 'zod';

import { type FetchLike, ShimHttpClient } from '../http/client.js';
import {
  type BotChallengePayload,
  buildDropBoxAckMessage,
  DropBoxPullResponseSchema,
  DropBoxSubmitResponseSchema,
  VapidPublicKeyResponseSchema,
  WebPushSubscriptionSchema,
} from '../wire/schemas.js';

export interface DropBoxAckSigner {
  did: string;
  sign(payload: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

export interface HttpDropBoxShimOptions {
  httpClient: ShimHttpClient;
  /** Authorized Space writer keypair or signer callback used to sign Drop-Box ACKs. */
  ackSigner: DropBoxAckSigner | Ed25519KeyPair;
}

const OkResponseSchema = z.object({ ok: z.literal(true) });

function resolveAckSigner(signer: DropBoxAckSigner | Ed25519KeyPair): DropBoxAckSigner {
  if ('privateKey' in signer) {
    return {
      did: signer.did,
      sign: (payload) => ed25519.sign(payload, signer.privateKey),
    };
  }
  return signer;
}

/**
 * HTTP Drop-Box & Web Push adapter implementing DropBoxShim (Spec 04 §3.3).
 */
export class HttpDropBoxShim implements DropBoxShim {
  private readonly httpClient: ShimHttpClient;
  private readonly ackSigner: DropBoxAckSigner;

  constructor(options: HttpDropBoxShimOptions) {
    this.httpClient = options.httpClient;
    this.ackSigner = resolveAckSigner(options.ackSigner);
  }

  public async pullPending(spaceDid: string): Promise<BufferedDropBoxItem[]> {
    const response = await this.httpClient.requestJson(
      'GET',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/dropbox`,
      DropBoxPullResponseSchema,
    );
    return response.items;
  }

  public async acknowledge(spaceDid: string, itemId: string): Promise<void> {
    const message = buildDropBoxAckMessage(spaceDid, itemId);
    const sigBytes = await this.ackSigner.sign(message);

    await this.httpClient.requestJson(
      'DELETE',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/dropbox/${encodeURIComponent(itemId)}`,
      OkResponseSchema,
      {
        body: {
          signerDid: this.ackSigner.did,
          signature: toBase64Url(sigBytes),
        },
      },
    );
  }

  public async registerWebPush(
    spaceDid: string,
    subscription: WebPushSubscriptionPayload,
  ): Promise<void> {
    const validated = WebPushSubscriptionSchema.parse(subscription);
    await this.httpClient.requestJson(
      'POST',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/push-subscriptions`,
      OkResponseSchema,
      { body: validated },
    );
  }

  public async getVapidPublicKey(): Promise<{ publicKey: string | null; enabled: boolean }> {
    return this.httpClient.requestJson(
      'GET',
      '/api/v1/push/vapid-public-key',
      VapidPublicKeyResponseSchema,
      { authenticated: false },
    );
  }
}

/**
 * Public, unauthenticated Drop-Box submission helper usable from storefronts and WebViews.
 */
export async function submitDropBoxEnvelope(options: {
  endpointUrl: string;
  envelope: DropBoxEnvelope;
  botChallenge?: BotChallengePayload;
  fetchImpl?: FetchLike;
}): Promise<{ id: string; receivedAt: string; expiresAt: string }> {
  const validatedEnvelope = DropBoxEnvelopeSchema.parse(options.envelope);
  const client = new ShimHttpClient({
    baseUrl: 'https://unused.local',
    fetchImpl: options.fetchImpl,
  });

  return client.requestJson('POST', options.endpointUrl, DropBoxSubmitResponseSchema, {
    authenticated: false,
    body: {
      envelope: validatedEnvelope,
      ...(options.botChallenge ? { botChallenge: options.botChallenge } : {}),
    },
  });
}
