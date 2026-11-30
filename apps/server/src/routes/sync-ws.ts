import { fromBase64Url, toBase64Url } from '@molecular/protocol';
import { WsClientFrameSchema, type WsServerFrame } from '@molecular/shims';
import type { FastifyInstance } from 'fastify';

import type { AuthenticatedContext, AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb } from '../db/control-plane.js';
import type { SpaceStoreManager } from '../storage/space-store-manager.js';
import { resolveHostContext } from './helpers.js';

interface ServerWsSocket {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  on(event: string, listener: (...args: unknown[]) => void): void;
}

function sendFrame(socket: ServerWsSocket, frame: WsServerFrame): void {
  if (socket.readyState === 1) {
    socket.send(JSON.stringify(frame));
  }
}

export interface SyncWsController {
  disconnectSpace(spaceDid: string, reason?: string): number;
  disconnectAccount(accountId: string, reason?: string): number;
}

/**
 * Registers the authenticated WebSocket blind-seeding sync endpoint (`/ws/sync`).
 * Enforces:
 * - Two-domain host isolation (core domain only)
 * - Session authentication BEFORE any Space lookup or data ingestion
 * - Per-account NVMe quota gating (always permitting 0-byte delete/prune tombstones)
 * - Live fan-out of newly synced archives to other connected peers of the same Space
 */
export function registerSyncWsRoute(
  app: FastifyInstance,
  deps: {
    config: ServerConfig;
    controlDb: ControlPlaneDb;
    authService: AuthService;
    spaceStoreManager: SpaceStoreManager;
  },
): SyncWsController {
  const { config, controlDb, authService, spaceStoreManager } = deps;
  const peersBySpace = new Map<string, Set<ServerWsSocket>>();
  const peersByAccount = new Map<string, Set<ServerWsSocket>>();

  app.get('/ws/sync', { websocket: true }, (rawSocket, req) => {
    const socket = rawSocket as unknown as ServerWsSocket;
    const hostCtx = resolveHostContext(req, config, controlDb);
    if (hostCtx.kind !== 'core') {
      sendFrame(socket, {
        type: 'error',
        code: 'FORBIDDEN_HOST',
        message: 'WebSocket sync is not available on storefront domains.',
      });
      socket.close(1008, 'Forbidden host');
      return;
    }

    let auth: AuthenticatedContext | null = null;
    const subscribedSpaces = new Set<string>();

    const cleanup = () => {
      for (const spaceDid of subscribedSpaces) {
        const set = peersBySpace.get(spaceDid);
        if (set) {
          set.delete(socket);
          if (set.size === 0) {
            peersBySpace.delete(spaceDid);
          }
        }
      }
      subscribedSpaces.clear();

      if (auth) {
        const acctSet = peersByAccount.get(auth.account.id);
        if (acctSet) {
          acctSet.delete(socket);
          if (acctSet.size === 0) {
            peersByAccount.delete(auth.account.id);
          }
        }
      }
    };

    socket.on('close', cleanup);
    socket.on('error', cleanup);

    socket.on('message', async (rawData: unknown) => {
      try {
        const text =
          typeof rawData === 'string'
            ? rawData
            : Buffer.isBuffer(rawData)
              ? rawData.toString('utf8')
              : String(rawData ?? '');
        let rawJson: unknown;
        try {
          rawJson = JSON.parse(text);
        } catch {
          sendFrame(socket, {
            type: 'error',
            code: 'INVALID_JSON',
            message: 'WebSocket sync frame must be valid JSON.',
          });
          return;
        }

        const parsed = WsClientFrameSchema.safeParse(rawJson);
        if (!parsed.success) {
          sendFrame(socket, {
            type: 'error',
            code: 'INVALID_FRAME',
            message: 'Unsupported or malformed sync frame.',
          });
          return;
        }

        const frame = parsed.data;

        // 1. Require authentication BEFORE any space lookup or sync operation
        if (frame.type === 'auth') {
          const verified = authService.verifyBearerToken(frame.token);
          if (!verified) {
            sendFrame(socket, {
              type: 'error',
              code: 'UNAUTHORIZED',
              message: 'Invalid or expired session token.',
            });
            socket.close(1008, 'Unauthorized');
            return;
          }

          const allowedSpaceDids: string[] = [];
          for (const spaceDid of frame.spaceDids) {
            if (controlDb.isBlocked('space_did', spaceDid)) {
              continue;
            }
            const space = controlDb.findSpaceByDid(spaceDid);
            if (space && space.account_id === verified.account.id && space.status === 'active') {
              allowedSpaceDids.push(spaceDid);
              subscribedSpaces.add(spaceDid);
              let set = peersBySpace.get(spaceDid);
              if (!set) {
                set = new Set();
                peersBySpace.set(spaceDid, set);
              }
              set.add(socket);
            }
          }

          if (allowedSpaceDids.length === 0) {
            sendFrame(socket, {
              type: 'error',
              code: 'NO_AUTHORIZED_SPACES',
              message: 'None of the requested spaceDids belong to this active account.',
            });
            socket.close(1008, 'No authorized spaces');
            return;
          }

          auth = verified;
          let acctPeers = peersByAccount.get(verified.account.id);
          if (!acctPeers) {
            acctPeers = new Set();
            peersByAccount.set(verified.account.id, acctPeers);
          }
          acctPeers.add(socket);
          sendFrame(socket, { type: 'auth_ok', spaceDids: allowedSpaceDids });
          return;
        }

        if (!auth) {
          sendFrame(socket, {
            type: 'error',
            code: 'UNAUTHENTICATED',
            message: 'Send auth frame before syncing.',
          });
          socket.close(1008, 'Unauthenticated');
          return;
        }

        if (!subscribedSpaces.has(frame.spaceDid)) {
          sendFrame(socket, {
            type: 'error',
            code: 'SPACE_NOT_SUBSCRIBED',
            message: `Space "${frame.spaceDid}" is not subscribed on this connection.`,
          });
          return;
        }

        if (frame.type === 'sync_pull') {
          const serverArchive = await spaceStoreManager.exportSpaceArchive(frame.spaceDid);
          sendFrame(socket, {
            type: 'sync_frame',
            spaceDid: frame.spaceDid,
            archiveBase64: toBase64Url(serverArchive),
          });
          return;
        }

        if (frame.type === 'sync_push') {
          let archiveBytes: Uint8Array;
          try {
            archiveBytes = fromBase64Url(frame.archiveBase64);
          } catch {
            sendFrame(socket, {
              type: 'error',
              code: 'INVALID_ARCHIVE',
              message: 'Invalid base64url archive payload.',
            });
            return;
          }

          const result = await spaceStoreManager.ingestArchiveWithQuota(
            frame.spaceDid,
            auth.account.id,
            archiveBytes,
          );

          if (!result.ok) {
            if (result.code === 'QUOTA_EXCEEDED') {
              sendFrame(socket, {
                type: 'quota_exceeded',
                spaceDid: frame.spaceDid,
                nvmeUsedBytes: result.nvmeUsedBytes ?? 0,
                nvmeLimitBytes: result.nvmeLimitBytes ?? 0,
                requiredBytes: result.requiredBytes ?? 0,
              });
            } else {
              sendFrame(socket, {
                type: 'error',
                code: result.code,
                message: result.message,
              });
            }
            return;
          }

          // Send merged server archive back to sender so WillowSpaceStore.sync() converges
          const mergedArchive = await spaceStoreManager.exportSpaceArchive(frame.spaceDid);
          const mergedBase64 = toBase64Url(mergedArchive);

          sendFrame(socket, {
            type: 'sync_frame',
            spaceDid: frame.spaceDid,
            archiveBase64: mergedBase64,
          });

          sendFrame(socket, {
            type: 'sync_ack',
            spaceDid: frame.spaceDid,
            nvmeUsedBytes: result.nvmeUsedBytes,
            nvmeLimitBytes: result.nvmeLimitBytes,
          });

          // Fan-out updated archive to other connected devices of the same Space
          const peers = peersBySpace.get(frame.spaceDid);
          if (peers) {
            for (const peer of peers) {
              if (peer !== socket) {
                sendFrame(peer, {
                  type: 'sync_frame',
                  spaceDid: frame.spaceDid,
                  archiveBase64: mergedBase64,
                });
              }
            }
          }
        }
      } catch (err) {
        req.log.error({ err }, 'Unhandled error in WebSocket sync handler');
        sendFrame(socket, {
          type: 'error',
          code: 'SYNC_INTERNAL_ERROR',
          message: err instanceof Error ? err.message : 'Internal sync error.',
        });
      }
    });
  });

  return {
    disconnectSpace(spaceDid: string, reason = 'Space unavailable'): number {
      const peers = peersBySpace.get(spaceDid);
      if (!peers) {
        return 0;
      }
      const snapshot = [...peers];
      for (const peer of snapshot) {
        sendFrame(peer, {
          type: 'error',
          code: 'SPACE_DISCONNECTED',
          message: reason,
        });
        peer.close(1008, reason);
      }
      return snapshot.length;
    },
    disconnectAccount(accountId: string, reason = 'Account suspended'): number {
      const peers = peersByAccount.get(accountId);
      if (!peers) {
        return 0;
      }
      const snapshot = [...peers];
      for (const peer of snapshot) {
        sendFrame(peer, {
          type: 'error',
          code: 'ACCOUNT_SUSPENDED',
          message: reason,
        });
        peer.close(1008, reason);
      }
      return snapshot.length;
    },
  };
}
