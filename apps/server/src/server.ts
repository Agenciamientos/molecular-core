import path from 'node:path';

import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import websocket from '@fastify/websocket';
import Fastify, { type FastifyInstance } from 'fastify';

import { ResendMailer } from './auth/resend-mailer.js';
import { AuthService, type Mailer, MemoryMailer } from './auth/service.js';
import { BackupService } from './backup/service.js';
import type { BackupStorageAdapter } from './backup/storage.js';
import { createServerConfig, type ServerConfig } from './config.js';
import { ControlPlaneDb } from './db/control-plane.js';
import {
  type BotChallengeVerifier,
  createBotChallengeVerifier,
} from './dropbox/bot-challenge.js';
import { type PushSender, WebPushSender } from './dropbox/push.js';
import type { CustomDomainDnsResolver } from './handles/custom-domain-verifier.js';
import { HandleRegistrySigner } from './handles/registry-signer.js';
import {
  LocalDiskObjectStorageAdapter,
  type ObjectStorageAdapter,
  S3ObjectStorageAdapter,
} from './media/object-storage.js';
import type {
  MolecularServerContext,
  MolecularServerPlugin,
  MolecularServerPluginHooks,
} from './plugins.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerChatInviteRoutes } from './routes/chat-invites.js';
import { registerDevicePairingRoutes } from './routes/device-pairing.js';
import { registerDiscoveryRoutes } from './routes/discovery.js';
import { registerDropBoxRoutes } from './routes/dropbox.js';
import { registerMediaRoutes } from './routes/media.js';
import { registerPostEngagementRoutes } from './routes/post-engagement.js';
import { registerSpaceRoutes } from './routes/spaces.js';
import { registerSyncWsRoute } from './routes/sync-ws.js';
import { SpaceStoreManager } from './storage/space-store-manager.js';

export interface CreateMolecularServerOptions {
  config?: Partial<ServerConfig>;
  mailer?: Mailer;
  pushSender?: PushSender;
  objectStorage?: ObjectStorageAdapter;
  backupStorage?: BackupStorageAdapter;
  botChallengeVerifier?: BotChallengeVerifier;
  /** Optional DNS resolver override for deterministic custom domain verification tests. */
  dnsResolver?: CustomDomainDnsResolver;
  logger?: boolean;
  /** Optional clock override for deterministic handle reservation/lease tests. */
  now?: () => number;
  /** Optional plugins extending the foundation server (e.g. storefront SSR, admin control plane). */
  plugins?: readonly MolecularServerPlugin[];
}

export interface MolecularServerInstance {
  readonly app: FastifyInstance;
  readonly backupService?: BackupService;
  readonly config: ServerConfig;
  readonly controlDb: ControlPlaneDb;
  readonly spaceStoreManager: SpaceStoreManager;
  readonly authService: AuthService;
  readonly handleRegistrySigner: HandleRegistrySigner;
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
    selfHealCorruptPayloads: config.selfHealCorruptPayloads,
  });

  const mailer =
    options.mailer ??
    (config.mailer?.provider === 'resend'
      ? new ResendMailer({
          apiKey: config.mailer.apiKey,
          from: config.mailer.from,
          appBaseUrl: config.publicBaseUrl,
        })
      : new MemoryMailer());
  const authService = new AuthService({ db: controlDb, config, mailer });
  const handleRegistrySigner = new HandleRegistrySigner(config.vaultKek, config.storefrontDomain);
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

  let publicOrigin: string | null = null;
  try {
    publicOrigin = new URL(config.publicBaseUrl).origin.toLowerCase();
  } catch {
    publicOrigin = null;
  }

  const isAllowedCorsOrigin = (origin: string | undefined): boolean => {
    if (!origin) {
      return true;
    }
    let parsed: URL;
    try {
      parsed = new URL(origin);
    } catch {
      return false;
    }
    const normalizedOrigin = parsed.origin.toLowerCase();
    const host = parsed.hostname.toLowerCase();
    if (publicOrigin && normalizedOrigin === publicOrigin) {
      return true;
    }
    if (
      host === config.coreDomain ||
      host.endsWith(`.${config.coreDomain}`) ||
      host === `api.${config.coreDomain}` ||
      host === `sync.${config.coreDomain}` ||
      host === config.storefrontDomain ||
      host.endsWith(`.${config.storefrontDomain}`)
    ) {
      return true;
    }
    if (config.allowedAppOrigins && config.allowedAppOrigins.length > 0) {
      if (config.allowedAppOrigins.includes(normalizedOrigin)) {
        return true;
      }
    } else if (parsed.protocol === 'https:') {
      return true;
    }
    if (
      config.enableDevHelpers &&
      (host === 'localhost' || host === '127.0.0.1' || host === '[::1]')
    ) {
      return true;
    }
    return false;
  };

  await app.register(cors, {
    origin: (origin, cb) => {
      cb(null, isAllowedCorsOrigin(origin));
    },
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
  registerSpaceRoutes(app, {
    config,
    controlDb,
    authService,
    spaceStoreManager,
    handleRegistrySigner,
    objectStorage,
    dnsResolver: options.dnsResolver,
    now: options.now,
  });
  const syncWsController = registerSyncWsRoute(app, {
    config,
    controlDb,
    authService,
    spaceStoreManager,
  });
  registerDropBoxRoutes(app, {
    config,
    controlDb,
    authService,
    spaceStoreManager,
    botChallengeVerifier,
    pushSender,
  });
  registerPostEngagementRoutes(app, {
    config,
    controlDb,
    authService,
    spaceStoreManager,
  });
  registerChatInviteRoutes(app, {
    config,
    controlDb,
    authService,
    now: options.now,
  });
  registerDevicePairingRoutes(app, {
    config,
    controlDb,
    authService,
    now: options.now,
  });
  registerMediaRoutes(app, { config, controlDb, authService, objectStorage });
  registerDiscoveryRoutes(app, {
    config,
    controlDb,
    spaceStoreManager,
    handleRegistrySigner,
    now: options.now,
  });

  const backupService = config.backup
    ? new BackupService({
        dataDir: config.dataDir,
        backupConfig: config.backup,
        storage: options.backupStorage,
        controlDb,
        spaceStoreManager,
      })
    : undefined;

  const pluginCtx: MolecularServerContext = {
    app,
    config,
    controlDb,
    spaceStoreManager,
    authService,
    handleRegistrySigner,
    syncWsController,
    mailer,
    pushSender,
    objectStorage,
    backupService,
    now: options.now,
    logger: options.logger,
  };

  const pluginHooks: MolecularServerPluginHooks[] = [];
  for (const plugin of options.plugins ?? []) {
    const hooks = await plugin.register(pluginCtx);
    if (hooks) {
      pluginHooks.push(hooks);
    }
  }

  const sweepTimer = setInterval(() => {
    try {
      controlDb.sweepExpired();
    } catch {
      // Non-fatal periodic sweep error
    }
  }, SWEEP_INTERVAL_MS);
  sweepTimer.unref();

  let closed = false;

  const instance: MolecularServerInstance = {
    app,
    backupService,
    config,
    controlDb,
    spaceStoreManager,
    authService,
    handleRegistrySigner,
    mailer,
    pushSender,
    objectStorage,
    async start(): Promise<string> {
      const address = await app.listen({ host: config.host, port: config.port });
      const started: MolecularServerPluginHooks[] = [];
      try {
        for (const hooks of pluginHooks) {
          if (hooks.start) {
            await hooks.start();
          }
          started.push(hooks);
        }
      } catch (err) {
        for (const hooks of started.reverse()) {
          if (hooks.close) {
            await hooks.close().catch(() => {});
          }
        }
        await app.close();
        throw err;
      }
      return address;
    },
    async close(): Promise<void> {
      if (closed) {
        return;
      }
      closed = true;
      clearInterval(sweepTimer);
      for (const hooks of [...pluginHooks].reverse()) {
        if (hooks.close) {
          await hooks.close();
        }
      }
      await app.close();
      await spaceStoreManager.close();
      controlDb.close();
    },
  };

  return instance;
}
