import type { FastifyInstance } from 'fastify';

import type { AuthService, Mailer } from './auth/service.js';
import type { BackupService } from './backup/service.js';
import type { ServerConfig } from './config.js';
import type { ControlPlaneDb } from './db/control-plane.js';
import type { PushSender } from './dropbox/push.js';
import type { HandleRegistrySigner } from './handles/registry-signer.js';
import type { ObjectStorageAdapter } from './media/object-storage.js';
import type { SyncWsController } from './routes/sync-ws.js';
import type { SpaceStoreManager } from './storage/space-store-manager.js';

export interface MolecularServerContext {
  readonly app: FastifyInstance;
  readonly config: ServerConfig;
  readonly controlDb: ControlPlaneDb;
  readonly spaceStoreManager: SpaceStoreManager;
  readonly authService: AuthService;
  readonly handleRegistrySigner: HandleRegistrySigner;
  readonly syncWsController: SyncWsController;
  readonly mailer: Mailer;
  readonly pushSender: PushSender;
  readonly objectStorage: ObjectStorageAdapter;
  readonly backupService?: BackupService;
  readonly now?: () => number;
  readonly logger?: boolean;
}

export interface MolecularServerPluginHooks {
  /** Called during `server.start()` after the main Fastify listener binds. */
  start?: () => Promise<void>;
  /** Called during `server.close()` before the main Fastify listener closes. */
  close?: () => Promise<void>;
}

/**
 * Extension point for optional server capabilities (such as commercial storefront
 * SSR rendering or network-isolated admin control planes) without coupling them
 * into the AGPL foundation server.
 */
export interface MolecularServerPlugin {
  readonly name: string;
  register(
    ctx: MolecularServerContext,
  ): Promise<MolecularServerPluginHooks | void> | MolecularServerPluginHooks | void;
}
