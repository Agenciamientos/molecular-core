import path from 'node:path';

import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import websocket from '@fastify/websocket';
import Fastify, { type FastifyInstance } from 'fastify';

import { AuthService, type Mailer, MemoryMailer } from './auth/service.js';
import { createServerConfig, type ServerConfig } from './config.js';
import { ControlPlaneDb } from './db/control-plane.js';
import {
  type BotChallengeVerifier,
  createBotChallengeVerifier,
} from './dropbox/bot-challenge.js';
import { type PushSender, WebPushSender } from './dropbox/push.js';
import {
  LocalDiskObjectStorageAdapter,
  type ObjectStorageAdapter,
  S3ObjectStorageAdapter,
} from './media/object-storage.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerDropBoxRoutes } from './routes/dropbox.js';
import { registerMediaRoutes } from './routes/media.js';
import { registerSpaceRoutes } from './routes/spaces.js';
import { registerStorefrontRoutes } from './routes/storefront.js';
import { registerSyncWsRoute } from './routes/sync-ws.js';
import { SpaceStoreManager } from './storage/space-store-manager.js';

export interface CreateMolecularServerOptions {
  config?: Partial<ServerConfig>;
  mailer?: Mailer;
  pushSender?: PushSender;
  objectStorage?: ObjectStorageAdapter;
  botChallengeVerifier?: BotChallengeVerifier;
  logger?: boolean;
}

export interface MolecularServerInstance {
  readonly app: FastifyInstance;
  readonly config: ServerConfig;
  readonly controlDb: ControlPlaneDb;
  readonly spaceStoreManager: SpaceStoreManager;
  readonly authService: AuthService;
  readonly mailer: Mailer;
  readonly pushSender: PushSender;
  readonly objectStorage: ObjectStorageAdapter;
  start(): Promise<string>;
  close(): Promise<void>;
}

const SWEEP_INTERVAL_MS = 5 * 60 * 1000;

/**
 * Instantiates the Single-VPS Removable Helper Server (Fastify v5 + node:sqlite + Willow).
 */
export async function createMolecularServer(
  options: CreateMolecularServerOptions = {},
): Promise<MolecularServerInstance> {
  const config = createServerConfig(options.config);
  const controlDb = new ControlPlaneDb(config.controlDbPath);
  const spaceStoreManager = new SpaceStoreManager({
    willowDbPath: config.willowDbPath,
    dataDir: config.dataDir,
    controlDb,
  });

  const mailer = options.mailer ?? new MemoryMailer();
  const authService = new AuthService({ db: controlDb, config, mailer });
  const pushSender = options.pushSender ?? new WebPushSender(config.vapid);
  const objectStorage =
    options.objectStorage ??
    (config.s3
      ? new S3ObjectStorageAdapter(config.s3)
      : new LocalDiskObjectStorageAdapter(path.join(config.dataDir, 'media')));
  const botChallengeVerifier =
    options.botChallengeVerifier ?? createBotChallengeVerifier(config.botChallenge);

  const app = Fastify({
    logger: options.logger ?? false,
    trustProxy: true,
    bodyLimit: 1024 * 1024, // 1 MB default JSON body cap
  });

  await app.register(helmet, {
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  });

  await app.register(cors, {
    origin: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  });

  await app.register(rateLimit, {
    global: false,
  });

  await app.register(websocket, {
    options: {
      // Allow up to 4 MB WS frame for full Space archive syncs
      maxPayload: 4 * 1024 * 1024,
    },
  });

  app.get('/healthz', async () => ({ status: 'ok' }));

  registerAuthRoutes(app, { config, controlDb, authService, mailer });
  registerSpaceRoutes(app, { config, controlDb, authService, spaceStoreManager });
  registerSyncWsRoute(app, { config, controlDb, authService, spaceStoreManager });
  registerDropBoxRoutes(app, {
    config,
    controlDb,
    authService,
    spaceStoreManager,
    botChallengeVerifier,
    pushSender,
  });
  registerMediaRoutes(app, { config, controlDb, authService, objectStorage });
  registerStorefrontRoutes(app, { config, controlDb, spaceStoreManager });

  const sweepTimer = setInterval(() => {
    try {
      controlDb.sweepExpired();
    } catch {
      // Non-fatal periodic sweep error
    }
  }, SWEEP_INTERVAL_MS);
  sweepTimer.unref();

  let closed = false;

  return {
    app,
    config,
    controlDb,
    spaceStoreManager,
    authService,
    mailer,
    pushSender,
    objectStorage,
    async start(): Promise<string> {
      return app.listen({ host: config.host, port: config.port });
    },
    async close(): Promise<void> {
      if (closed) {
        return;
      }
      closed = true;
      clearInterval(sweepTimer);
      await app.close();
      await spaceStoreManager.close();
      controlDb.close();
    },
  };
}
