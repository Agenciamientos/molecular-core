import {
  type CapabilityGrant,
  decodeEd25519DidKey,
  fromBase64Url,
  toBase64Url,
  verifyCapabilityChain,
} from '@molecular/protocol';
import {
  buildWsCapAuthMessage,
  WsClientFrameSchema,
  type WsServerFrame,
} from '@molecular/shims';
import { ed25519 } from '@noble/curves/ed25519';
import type { FastifyInstance } from 'fastify';

import type { AuthService } from '../auth/service.js';
import type { ServerConfig } from '../config.js';
import type { ControlPlaneDb } from '../db/control-plane.js';
import type { SpaceStoreManager } from '../storage/space-store-manager.js';
import { resolveHostContext } from './helpers.js';

const CAP_AUTH_CLOCK_SKEW_MS = 5 * 60 * 1000;

interface SpaceSubscription {
  hostAccountId: string;
  canWrite: boolean;
  /** Present for UCAN-authenticated (`auth_cap`) peers; enforced per path on sync_push. */
  caps?: readonly CapabilityGrant[];
}

interface WsSessionContext {
  actorDid: string;
  accountId: string | null;
}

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

    // Optional explicit origin allowlist for external UCAN apps (MOLECULAR_ALLOWED_APP_ORIGINS)
    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
    if (originHeader && config.allowedAppOrigins && config.allowedAppOrigins.length > 0) {
      let originAllowed = false;
      try {
        const parsedOrigin = new URL(originHeader);
        const normalizedOrigin = parsedOrigin.origin.toLowerCase();
        const originHost = parsedOrigin.hostname.toLowerCase();
        const publicOrigin = (() => {
          try {
            return new URL(config.publicBaseUrl).origin.toLowerCase();
          } catch {
            return null;
          }
        })();
        if (
          (publicOrigin && normalizedOrigin === publicOrigin) ||
          originHost === config.coreDomain ||
          originHost.endsWith(`.${config.coreDomain}`) ||
          config.allowedAppOrigins.includes(normalizedOrigin) ||
          (config.enableDevHelpers &&
            (originHost === 'localhost' || originHost === '127.0.0.1' || originHost === '[::1]'))
        ) {
          originAllowed = true;
        }
      } catch {
        originAllowed = false;
      }
      if (!originAllowed) {
        sendFrame(socket, {
          type: 'error',
          code: 'FORBIDDEN_ORIGIN',
          message: 'WebSocket sync origin is not permitted by MOLECULAR_ALLOWED_APP_ORIGINS.',
        });
        socket.close(1008, 'Forbidden origin');
        return;
      }
    }

    let session: WsSessionContext | null = null;
    const subscribedSpaces = new Map<string, SpaceSubscription>();

    const cleanup = () => {
      for (const spaceDid of subscribedSpaces.keys()) {
        const set = peersBySpace.get(spaceDid);
        if (set) {
          set.delete(socket);
          if (set.size === 0) {
            peersBySpace.delete(spaceDid);
          }
        }
      }
      subscribedSpaces.clear();

      if (session?.accountId) {
        const acctSet = peersByAccount.get(session.accountId);
        if (acctSet) {
          acctSet.delete(socket);
          if (acctSet.size === 0) {
            peersByAccount.delete(session.accountId);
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

        // 1a. Account owner authentication (Bearer session token)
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
              subscribedSpaces.set(spaceDid, {
                hostAccountId: space.account_id,
                canWrite: true,
              });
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

          session = {
            actorDid: verified.account.auth_did,
            accountId: verified.account.id,
          };
          let acctPeers = peersByAccount.get(verified.account.id);
          if (!acctPeers) {
            acctPeers = new Set();
            peersByAccount.set(verified.account.id, acctPeers);
          }
          acctPeers.add(socket);
          sendFrame(socket, { type: 'auth_ok', spaceDids: allowedSpaceDids });
          return;
        }

        // 1b. Capability-based peer/guest authentication (UCAN + Ed25519 proof of possession)
        if (frame.type === 'auth_cap') {
          const nowMs = Date.now();
          // Security ordering: validate expiration, freshness, and proof BEFORE any Space/DB lookup
          if (frame.capability.exp !== undefined && nowMs >= frame.capability.exp) {
            sendFrame(socket, {
              type: 'error',
              code: 'CAPABILITY_EXPIRED',
              message: 'Capability token has expired.',
            });
            socket.close(1008, 'Capability expired');
            return;
          }
          if (frame.capability.nbf !== undefined && nowMs < frame.capability.nbf) {
            sendFrame(socket, {
              type: 'error',
              code: 'CAPABILITY_NOT_YET_VALID',
              message: 'Capability token is not yet valid.',
            });
            socket.close(1008, 'Capability not yet valid');
            return;
          }
          if (Math.abs(nowMs - frame.timestampMs) > CAP_AUTH_CLOCK_SKEW_MS) {
            sendFrame(socket, {
              type: 'error',
              code: 'AUTH_TIMESTAMP_EXPIRED',
              message: 'Capability auth timestamp is outside the allowed clock skew window.',
            });
            socket.close(1008, 'Expired timestamp');
            return;
          }

          let proofValid = false;
          try {
            const audPubKey = decodeEd25519DidKey(frame.capability.aud);
            const sigBytes = fromBase64Url(frame.proofSignature);
            const proofMsg = buildWsCapAuthMessage(frame.spaceDid, frame.nonce, frame.timestampMs);
            proofValid = sigBytes.length === 64 && ed25519.verify(sigBytes, proofMsg, audPubKey);
          } catch {
            proofValid = false;
          }
          if (!proofValid) {
            sendFrame(socket, {
              type: 'error',
              code: 'INVALID_CAPABILITY_PROOF',
              message: 'Capability proof-of-possession signature verification failed.',
            });
            socket.close(1008, 'Invalid capability proof');
            return;
          }

          if (controlDb.isBlocked('space_did', frame.spaceDid)) {
            sendFrame(socket, {
              type: 'error',
              code: 'SPACE_BLOCKED',
              message: 'Target Space is unavailable.',
            });
            socket.close(1008, 'Space blocked');
            return;
          }

          const space = controlDb.findSpaceByDid(frame.spaceDid);
          if (!space || space.status !== 'active') {
            sendFrame(socket, {
              type: 'error',
              code: 'SPACE_NOT_FOUND',
              message: 'Target Space is not registered or is inactive.',
            });
            socket.close(1008, 'Space not found');
            return;
          }

          const state = await spaceStoreManager.loadMaterializedControlState(frame.spaceDid);
          if (!state) {
            sendFrame(socket, {
              type: 'error',
              code: 'SPACE_NOT_INITIALIZED',
              message: 'Space control log is not yet initialized on this relay.',
            });
            socket.close(1008, 'Space not initialized');
            return;
          }

          const activeStewards = new Set<string>();
          for (const [did, member] of state.members.entries()) {
            if (member.role === 'steward' && !state.revokedDids.has(did)) {
              activeStewards.add(did);
            }
          }

          const capCheck = verifyCapabilityChain(frame.capability, {
            expectedSpaceDid: frame.spaceDid,
            trustedRoots: activeStewards,
            revokedDids: state.revokedDids,
            nowMs,
          });
          if (!capCheck.valid) {
            sendFrame(socket, {
              type: 'error',
              code: 'INVALID_CAPABILITY',
              message: capCheck.reason ?? 'Capability verification failed.',
            });
            socket.close(1008, 'Invalid capability');
            return;
          }

          const audDid = frame.capability.aud;
          if (!state.members.has(audDid) || state.revokedDids.has(audDid)) {
            sendFrame(socket, {
              type: 'error',
              code: 'MEMBER_NOT_AUTHORIZED',
              message: 'Capability audience is not an active member of this Space.',
            });
            socket.close(1008, 'Member not authorized');
            return;
          }

          const canRead = frame.capability.caps.some(
            (c) => c.can === '*' || c.can === 'app/read' || c.can === 'app/write',
          );
          if (!canRead) {
            sendFrame(socket, {
              type: 'error',
              code: 'INSUFFICIENT_CAPABILITY',
              message: 'Capability does not grant Space read access.',
            });
            socket.close(1008, 'Insufficient capability');
            return;
          }

          const canWrite = frame.capability.caps.some(
            (c) => c.can === '*' || c.can === 'app/write',
          );

          subscribedSpaces.set(frame.spaceDid, {
            hostAccountId: space.account_id,
            canWrite,
            caps: frame.capability.caps,
          });
          let set = peersBySpace.get(frame.spaceDid);
          if (!set) {
            set = new Set();
            peersBySpace.set(frame.spaceDid, set);
          }
          set.add(socket);

          session = {
            actorDid: audDid,
            accountId: null,
          };
          sendFrame(socket, { type: 'auth_ok', spaceDids: [frame.spaceDid] });
          return;
        }

        if (!session) {
          sendFrame(socket, {
            type: 'error',
            code: 'UNAUTHENTICATED',
            message: 'Send auth or auth_cap frame before syncing.',
          });
          socket.close(1008, 'Unauthenticated');
          return;
        }

        const subscription = subscribedSpaces.get(frame.spaceDid);
        if (!subscription) {
          sendFrame(socket, {
            type: 'error',
            code: 'SPACE_NOT_SUBSCRIBED',
            message: `Space "${frame.spaceDid}" is not subscribed on this connection.`,
          });
          return;
        }

        if (frame.type === 'ephemeral') {
          const peers = peersBySpace.get(frame.spaceDid);
          if (peers) {
            for (const peer of peers) {
              if (peer !== socket) {
                sendFrame(peer, {
                  type: 'ephemeral',
                  spaceDid: frame.spaceDid,
                  senderDid: session.actorDid,
                  topic: frame.topic,
                  payloadBase64: frame.payloadBase64,
                });
              }
            }
          }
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
          if (!subscription.canWrite) {
            sendFrame(socket, {
              type: 'error',
              code: 'FORBIDDEN_WRITE',
              message: 'Current capability is read-only for this Space.',
            });
            return;
          }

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
            subscription.hostAccountId,
            archiveBytes,
            subscription.caps,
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
