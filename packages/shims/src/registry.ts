import type {
  DropBoxShim,
  IdentityShim,
  MediaShim,
  RelaySyncShim,
} from '@molecular/protocol';

import { type DropBoxAckSigner, HttpDropBoxShim } from './dropbox/http-dropbox-shim.js';
import { type FetchLike, ShimHttpClient } from './http/client.js';
import { CustodialIdentityShim } from './identity/custodial-identity-shim.js';
import {
  type SeedStorageAdapter,
  SovereignIdentityShim,
} from './identity/sovereign-identity-shim.js';
import { HttpMediaShim } from './media/http-media-shim.js';
import {
  type WebSocketFactory,
  WebSocketRelaySyncShim,
} from './relay/websocket-relay-sync-shim.js';

export interface ShimBundle {
  readonly httpClient: ShimHttpClient;
  readonly identity: IdentityShim;
  readonly relay: RelaySyncShim;
  readonly media: MediaShim;
  createDropBoxShim(ackSigner: DropBoxAckSigner): DropBoxShim;
}

export interface CreateWeb2ShimsOptions {
  serverUrl: string;
  wsUrl?: string;
  identityMode: 'sovereign-local' | 'custodial';
  seedStorage?: SeedStorageAdapter;
  fetchImpl?: FetchLike;
  webSocketFactory?: WebSocketFactory;
}

/**
 * Factory creating the Phase 1 Web 2 helper shim bundle behind Spec 04 interfaces.
 * Future native P2P runtimes can supply an alternative ShimBundle with zero app changes.
 */
export function createWeb2Shims(options: CreateWeb2ShimsOptions): ShimBundle {
  const httpClient = new ShimHttpClient({
    baseUrl: options.serverUrl,
    fetchImpl: options.fetchImpl,
  });

  const identity: IdentityShim =
    options.identityMode === 'custodial'
      ? new CustodialIdentityShim({ httpClient })
      : new SovereignIdentityShim({ storage: options.seedStorage, httpClient });

  const relay = new WebSocketRelaySyncShim({
    httpClient,
    wsUrl: options.wsUrl,
    webSocketFactory: options.webSocketFactory,
  });

  const media = new HttpMediaShim({ httpClient });

  return {
    httpClient,
    identity,
    relay,
    media,
    createDropBoxShim: (ackSigner) => new HttpDropBoxShim({ httpClient, ackSigner }),
  };
}
