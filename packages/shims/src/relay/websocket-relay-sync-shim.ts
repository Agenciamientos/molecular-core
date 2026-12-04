import {
  bytesToUtf8,
  type CapabilityToken,
  type Ed25519KeyPair,
  type EphemeralChannel,
  fromBase64Url,
  type QuotaStatus,
  randomBytes,
  type RelaySyncShim,
  type SpaceKind,
  type SyncTransport,
  toBase64Url,
} from '@molecular/protocol';
import { ed25519 } from '@noble/curves/ed25519';

import type { ShimHttpClient } from '../http/client.js';
import {
  buildWsCapAuthMessage,
  type CustomDomainResponse,
  CustomDomainResponseSchema,
  type DeleteSpaceResponse,
  DeleteSpaceResponseSchema,
  PruneResponseSchema,
  QuotaStatusSchema,
  type RedeemVoucherResponse,
  RedeemVoucherResponseSchema,
  type SpaceInfo,
  SpaceInfoSchema,
  type SpaceLookupResponse,
  SpaceLookupResponseSchema,
  SpaceListResponseSchema,
  type WsClientFrame,
  WsServerFrameSchema,
} from '../wire/schemas.js';

export class QuotaExceededError extends Error {
  public readonly spaceDid: string;
  public readonly nvmeUsedBytes: number;
  public readonly nvmeLimitBytes: number;
  public readonly requiredBytes: number;

  constructor(details: {
    spaceDid: string;
    nvmeUsedBytes: number;
    nvmeLimitBytes: number;
    requiredBytes: number;
  }) {
    super(
      `NVMe quota exceeded for ${details.spaceDid}: used ${details.nvmeUsedBytes} / ${details.nvmeLimitBytes} bytes (required ${details.requiredBytes}).`,
    );
    this.name = 'QuotaExceededError';
    this.spaceDid = details.spaceDid;
    this.nvmeUsedBytes = details.nvmeUsedBytes;
    this.nvmeLimitBytes = details.nvmeLimitBytes;
    this.requiredBytes = details.requiredBytes;
  }
}

export interface WebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
}

export type WebSocketFactory = (url: string) => WebSocketLike;

export interface WebSocketRelaySyncShimOptions {
  httpClient: ShimHttpClient;
  /** Override ws:// or wss:// URL; derived from httpClient.baseUrl + "/ws/sync" if omitted. */
  wsUrl?: string;
  webSocketFactory?: WebSocketFactory;
  onQuotaExceeded?: (error: QuotaExceededError) => void;
  /** Maximum time (ms) to wait for WebSocket open + auth_ok. Default 8000ms. */
  connectTimeoutMs?: number;
}

function defaultWsUrl(baseUrl: string): string {
  const url = new URL(baseUrl);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.pathname = `${url.pathname.replace(/\/+$/, '')}/ws/sync`;
  return url.toString();
}

function extractArchiveSpaceDid(frame: Uint8Array, fallback?: string): string {
  try {
    const parsed = JSON.parse(bytesToUtf8(frame)) as { spaceDid?: unknown };
    if (typeof parsed.spaceDid === 'string' && parsed.spaceDid.length > 0) {
      return parsed.spaceDid;
    }
  } catch {
    // Fall back if frame is non-JSON in future transport versions.
  }
  if (fallback) {
    return fallback;
  }
  throw new Error('Unable to determine target spaceDid for outgoing sync frame.');
}

/**
 * WebSocket blind-seeding and quota shim implementing RelaySyncShim (Spec 04 §3.2).
 * Multiplexes one or more Spaces over a single authenticated wss:// connection.
 */
export class WebSocketRelaySyncShim implements RelaySyncShim {
  private readonly httpClient: ShimHttpClient;
  private readonly wsUrl: string;
  private readonly webSocketFactory: WebSocketFactory;
  private readonly onQuotaExceeded?: (error: QuotaExceededError) => void;
  private readonly connectTimeoutMs: number;

  private socket: WebSocketLike | null = null;
  private connectedSpaceDids: string[] = [];
  private readonly frameListenersBySpace = new Map<string, Set<(frame: Uint8Array) => void>>();
  private readonly ephemeralListeners = new Map<
    string,
    Set<(bytes: Uint8Array, peerDid?: string) => void>
  >();
  private readonly quotaListeners = new Set<(err: QuotaExceededError) => void>();
  private readonly errorListeners = new Set<(err: Error) => void>();

  constructor(options: WebSocketRelaySyncShimOptions) {
    this.httpClient = options.httpClient;
    this.wsUrl = options.wsUrl ?? defaultWsUrl(options.httpClient.baseUrl);
    this.webSocketFactory =
      options.webSocketFactory ?? ((url) => new globalThis.WebSocket(url) as unknown as WebSocketLike);
    this.onQuotaExceeded = options.onQuotaExceeded;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 8_000;
  }

  public async registerSpace(options: {
    spaceDid: string;
    subdomain?: string;
    kind?: SpaceKind;
    nvmeCapBytes?: number | null;
  }): Promise<SpaceInfo> {
    return this.httpClient.requestJson('POST', '/api/v1/spaces', SpaceInfoSchema, {
      body: {
        spaceDid: options.spaceDid,
        ...(options.subdomain ? { subdomain: options.subdomain } : {}),
        ...(options.kind ? { kind: options.kind } : {}),
        ...(options.nvmeCapBytes !== undefined ? { nvmeCapBytes: options.nvmeCapBytes } : {}),
      },
    });
  }

  public async listSpaces(): Promise<SpaceInfo[]> {
    const res = await this.httpClient.requestJson('GET', '/api/v1/spaces', SpaceListResponseSchema);
    return res.spaces;
  }

  public async getSpaceInfo(spaceDid: string): Promise<SpaceLookupResponse> {
    return this.httpClient.requestJson(
      'GET',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}`,
      SpaceLookupResponseSchema,
    );
  }

  public async deleteSpace(spaceDid: string): Promise<DeleteSpaceResponse> {
    return this.httpClient.requestJson(
      'DELETE',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}`,
      DeleteSpaceResponseSchema,
    );
  }

  public async claimHandle(spaceDid: string, handle: string): Promise<SpaceInfo> {
    return this.httpClient.requestJson(
      'POST',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/handle`,
      SpaceInfoSchema,
      {
        body: { handle },
      },
    );
  }

  public async setCustomDomain(spaceDid: string, domain: string): Promise<CustomDomainResponse> {
    return this.httpClient.requestJson(
      'POST',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/custom-domain`,
      CustomDomainResponseSchema,
      {
        body: { domain },
      },
    );
  }

  public async verifyCustomDomain(spaceDid: string): Promise<CustomDomainResponse> {
    return this.httpClient.requestJson(
      'POST',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/custom-domain/verify`,
      CustomDomainResponseSchema,
    );
  }

  public async removeCustomDomain(spaceDid: string): Promise<SpaceInfo> {
    return this.httpClient.requestJson(
      'DELETE',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/custom-domain`,
      SpaceInfoSchema,
    );
  }

  public async redeemVoucher(code: string): Promise<RedeemVoucherResponse> {
    return this.httpClient.requestJson(
      'POST',
      '/api/v1/account/redeem-voucher',
      RedeemVoucherResponseSchema,
      {
        body: { code },
      },
    );
  }

  public async connect(spaceDids: string[]): Promise<SyncTransport> {
    if (spaceDids.length === 0) {
      throw new Error('connect() requires at least one spaceDid.');
    }

    const token = await this.httpClient.resolveToken();
    if (!token) {
      throw new Error('Cannot connect RelaySyncShim without an authenticated session token.');
    }

    const authFrame: WsClientFrame = {
      type: 'auth',
      token,
      spaceDids,
    };
    await this.openAuthenticatedSocket(authFrame, spaceDids);

    const defaultSpaceDid = spaceDids.length === 1 ? spaceDids[0] : undefined;
    return this.createTransportHandle(defaultSpaceDid);
  }

  /**
   * Connects to `/ws/sync` as an invited non-owner peer (e.g., anonymous guest or
   * team member) using a UCAN-aligned `CapabilityToken` + Ed25519 proof of possession.
   * Requires zero server account or bearer token.
   */
  public async connectWithCapability(options: {
    spaceDid: string;
    capability: CapabilityToken;
    actor: Ed25519KeyPair;
  }): Promise<SyncTransport> {
    if (options.capability.aud !== options.actor.did) {
      throw new Error('Capability token audience (aud) must match actor.did.');
    }
    const nonce = toBase64Url(randomBytes(18));
    const timestampMs = Date.now();
    const proofMsg = buildWsCapAuthMessage(options.spaceDid, nonce, timestampMs);
    const proofSignature = toBase64Url(ed25519.sign(proofMsg, options.actor.privateKey));

    const authFrame: WsClientFrame = {
      type: 'auth_cap',
      spaceDid: options.spaceDid,
      capability: options.capability,
      nonce,
      timestampMs,
      proofSignature,
    };
    await this.openAuthenticatedSocket(authFrame, [options.spaceDid]);
    return this.createTransportHandle(options.spaceDid);
  }

  private async openAuthenticatedSocket(
    authFrame: WsClientFrame,
    spaceDids: string[],
  ): Promise<void> {
    await this.disconnect();

    const ws = this.webSocketFactory(this.wsUrl);
    this.socket = ws;
    this.connectedSpaceDids = [...spaceDids];

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;

      const clearTimer = () => {
        if (timer !== undefined) {
          clearTimeout(timer);
          timer = undefined;
        }
      };

      if (this.connectTimeoutMs > 0) {
        timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            if (this.socket === ws) {
              this.socket = null;
            }
            try {
              ws.close(1000, 'connect timeout');
            } catch {
              // Ignore close failure
            }
            reject(new Error(`WebSocket sync connection timed out after ${this.connectTimeoutMs}ms.`));
          }
        }, this.connectTimeoutMs);
      }

      const onOpen = () => {
        ws.send(JSON.stringify(authFrame));
      };

      const onMessage = (rawEvent: unknown) => {
        const data = (rawEvent as { data?: unknown }).data;
        const text = typeof data === 'string' ? data : '';
        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(text);
        } catch {
          return;
        }
        const parsed = WsServerFrameSchema.safeParse(parsedJson);
        if (!parsed.success) {
          return;
        }

        const frame = parsed.data;
        if (!settled) {
          if (frame.type === 'auth_ok') {
            settled = true;
            clearTimer();
            resolve();
            return;
          }
          if (frame.type === 'error') {
            settled = true;
            clearTimer();
            reject(new Error(`Sync auth failed (${frame.code}): ${frame.message}`));
            ws.close();
            return;
          }
        }

        this.handleServerFrame(frame);
      };

      const onError = () => {
        if (!settled) {
          settled = true;
          clearTimer();
          reject(new Error(`WebSocket connection error to ${this.wsUrl}`));
        } else if (this.socket === ws) {
          this.emitTransportError(new Error(`WebSocket error on ${this.wsUrl}`));
        }
      };

      const onClose = () => {
        if (!settled) {
          settled = true;
          clearTimer();
          reject(new Error('WebSocket closed before authentication completed.'));
        } else if (this.socket === ws) {
          this.socket = null;
          this.emitTransportError(new Error('WebSocket closed during sync.'));
        }
      };

      ws.addEventListener('open', onOpen);
      ws.addEventListener('message', onMessage);
      ws.addEventListener('error', onError);
      ws.addEventListener('close', onClose);
    });
  }

  /**
   * Creates a Space-scoped `EphemeralChannel` (Spec 04 §2) over the active WebSocket
   * for non-persisted real-time traffic (typing indicators, live presence, WebRTC signaling).
   */
  public createEphemeralChannel(spaceDid: string): EphemeralChannel {
    return {
      publish: async (topic: string, bytes: Uint8Array): Promise<void> => {
        if (!this.socket || this.socket.readyState !== 1) {
          throw new Error('WebSocketRelaySyncShim is not connected.');
        }
        const frame: WsClientFrame = {
          type: 'ephemeral',
          spaceDid,
          topic,
          payloadBase64: toBase64Url(bytes),
        };
        this.socket.send(JSON.stringify(frame));
      },
      subscribe: (
        topic: string,
        listener: (bytes: Uint8Array, peerDid?: string) => void,
      ): (() => void) => {
        const key = `${spaceDid}:${topic}`;
        let set = this.ephemeralListeners.get(key);
        if (!set) {
          set = new Set();
          this.ephemeralListeners.set(key, set);
        }
        set.add(listener);
        return () => {
          const current = this.ephemeralListeners.get(key);
          if (current) {
            current.delete(listener);
            if (current.size === 0) {
              this.ephemeralListeners.delete(key);
            }
          }
        };
      },
    };
  }

  /**
   * Returns a Space-scoped SyncTransport backed by the active multiplexed WebSocket.
   */
  public getTransportForSpace(spaceDid: string): SyncTransport {
    if (!this.socket || !this.connectedSpaceDids.includes(spaceDid)) {
      throw new Error(`Space "${spaceDid}" is not connected on this RelaySyncShim.`);
    }
    return this.createTransportHandle(spaceDid);
  }

  private emitTransportError(error: Error): void {
    for (const listener of [...this.errorListeners]) {
      listener(error);
    }
  }

  private handleServerFrame(frame: ReturnType<typeof WsServerFrameSchema.parse>): void {
    if (frame.type === 'sync_frame') {
      const bytes = fromBase64Url(frame.archiveBase64);
      const listeners = this.frameListenersBySpace.get(frame.spaceDid);
      if (listeners && listeners.size > 0) {
        for (const listener of listeners) {
          listener(bytes.slice());
        }
      }
      return;
    }

    if (frame.type === 'ephemeral') {
      const bytes = fromBase64Url(frame.payloadBase64);
      const listeners = this.ephemeralListeners.get(`${frame.spaceDid}:${frame.topic}`);
      if (listeners && listeners.size > 0) {
        for (const listener of listeners) {
          listener(bytes.slice(), frame.senderDid);
        }
      }
      return;
    }

    if (frame.type === 'quota_exceeded') {
      const err = new QuotaExceededError(frame);
      this.onQuotaExceeded?.(err);
      for (const listener of this.quotaListeners) {
        listener(err);
      }
      this.emitTransportError(err);
      return;
    }

    if (frame.type === 'error') {
      this.emitTransportError(new Error(`Sync error (${frame.code}): ${frame.message}`));
    }
  }

  private createTransportHandle(scopedSpaceDid?: string): SyncTransport {
    const id = `ws-relay:${scopedSpaceDid ?? 'multi'}`;

    return {
      id,
      kind: 'websocket',
      send: async (frame: Uint8Array): Promise<void> => {
        if (!this.socket || this.socket.readyState !== 1) {
          throw new Error('WebSocketRelaySyncShim is not connected.');
        }
        const targetSpaceDid = scopedSpaceDid ?? extractArchiveSpaceDid(frame);
        const message: WsClientFrame = {
          type: 'sync_push',
          spaceDid: targetSpaceDid,
          archiveBase64: toBase64Url(frame),
        };
        this.socket.send(JSON.stringify(message));
      },
      onFrame: (listener: (frame: Uint8Array) => void): (() => void) => {
        const targetSpaces = scopedSpaceDid ? [scopedSpaceDid] : this.connectedSpaceDids;
        for (const spaceDid of targetSpaces) {
          let set = this.frameListenersBySpace.get(spaceDid);
          if (!set) {
            set = new Set();
            this.frameListenersBySpace.set(spaceDid, set);
          }
          set.add(listener);
        }

        return () => {
          for (const spaceDid of targetSpaces) {
            this.frameListenersBySpace.get(spaceDid)?.delete(listener);
          }
        };
      },
      onError: (listener: (error: Error) => void): (() => void) => {
        this.errorListeners.add(listener);
        return () => {
          this.errorListeners.delete(listener);
        };
      },
      close: async (): Promise<void> => {
        await this.disconnect();
      },
    };
  }

  public onQuotaRejection(listener: (err: QuotaExceededError) => void): () => void {
    this.quotaListeners.add(listener);
    return () => {
      this.quotaListeners.delete(listener);
    };
  }

  public async disconnect(): Promise<void> {
    const hadSocket = this.socket !== null;
    if (this.socket) {
      const ws = this.socket;
      this.socket = null;
      try {
        ws.close(1000, 'client disconnect');
      } catch {
        // Ignore already-closed sockets
      }
    }
    if (hadSocket && this.errorListeners.size > 0) {
      this.emitTransportError(new Error('WebSocket disconnected before sync completed.'));
    }
    this.connectedSpaceDids = [];
    this.frameListenersBySpace.clear();
    this.errorListeners.clear();
  }

  public async getQuotaStatus(): Promise<QuotaStatus> {
    return this.httpClient.requestJson('GET', '/api/v1/account/quota', QuotaStatusSchema);
  }

  public async requestServerPrune(
    spaceDid: string,
    prefix?: string,
  ): Promise<{ reclaimedBytes: number }> {
    const res = await this.httpClient.requestJson(
      'POST',
      `/api/v1/spaces/${encodeURIComponent(spaceDid)}/prune`,
      PruneResponseSchema,
      {
        body: prefix ? { prefix } : {},
      },
    );
    return { reclaimedBytes: res.reclaimedBytes };
  }
}
