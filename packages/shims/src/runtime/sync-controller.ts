import type {
  BufferedDropBoxItem,
  DropBoxShim,
  QuotaStatus,
  RelaySyncShim,
  SpaceStore,
  SyncTransport,
} from '@molecular/protocol';

export type SyncLifecycleState = 'idle' | 'syncing' | 'synced' | 'offline' | 'error';

export interface SyncControllerSnapshot {
  status: SyncLifecycleState;
  lastSyncedAt: string | null;
  quota: QuotaStatus | null;
  pendingDropBoxCount: number;
  lastError: string | null;
}

export interface SyncControllerOptions {
  store: SpaceStore;
  relay: RelaySyncShim;
  /** Optional custom transport connector (e.g. capability-authenticated `/ws/sync` for joined Spaces). */
  connectTransport?: () => Promise<SyncTransport>;
  dropBox?: DropBoxShim;
  /** Callback invoked for each pulled Drop-Box item; returning true sends signed ACK. */
  onDropBoxItem?: (item: BufferedDropBoxItem) => Promise<boolean>;
  /** Optional browser-like event target for online/offline & visibilitychange hooks. */
  windowTarget?: {
    addEventListener(type: string, listener: () => void): void;
    removeEventListener(type: string, listener: () => void): void;
  };
  documentTarget?: {
    readonly visibilityState?: string;
    addEventListener(type: string, listener: () => void): void;
    removeEventListener(type: string, listener: () => void): void;
  };
  /** Optional debounce delay (ms) for auto-syncing after local mutations. Default 600ms. */
  localChangeDebounceMs?: number;
}

/**
 * Framework-agnostic local-first synchronization & Drop-Box lifecycle controller.
 * Exposes standard subscribe/getSnapshot primitives compatible with React's useSyncExternalStore
 * or any other UI framework (ADR-002).
 */
export class SyncController {
  private readonly store: SpaceStore;
  private readonly relay: RelaySyncShim;
  private readonly connectTransport?: () => Promise<SyncTransport>;
  private readonly dropBox?: DropBoxShim;
  private readonly onDropBoxItem?: (item: BufferedDropBoxItem) => Promise<boolean>;
  private readonly windowTarget?: SyncControllerOptions['windowTarget'];
  private readonly documentTarget?: SyncControllerOptions['documentTarget'];
  private readonly debounceMs: number;

  private readonly listeners = new Set<() => void>();
  private snapshot: SyncControllerSnapshot = {
    status: 'idle',
    lastSyncedAt: null,
    quota: null,
    pendingDropBoxCount: 0,
    lastError: null,
  };

  private started = false;
  private syncInFlight: Promise<void> | null = null;
  private debounceTimer: ReturnType<typeof setTimeout> | null = null;
  private unsubStore: (() => void) | null = null;

  private readonly handleOnline = () => {
    void this.syncAndPull();
  };

  private readonly handleOffline = () => {
    this.update({ status: 'offline' });
  };

  private readonly handleVisibilityChange = () => {
    const state = this.documentTarget?.visibilityState;
    if (state === 'hidden') {
      void this.syncNow();
    } else if (state === 'visible') {
      void this.syncAndPull();
    }
  };

  constructor(options: SyncControllerOptions) {
    this.store = options.store;
    this.relay = options.relay;
    this.connectTransport = options.connectTransport;
    this.dropBox = options.dropBox;
    this.onDropBoxItem = options.onDropBoxItem;
    this.windowTarget =
      options.windowTarget ??
      (typeof globalThis.window !== 'undefined' ? globalThis.window : undefined);
    this.documentTarget =
      options.documentTarget ??
      (typeof globalThis.document !== 'undefined' ? globalThis.document : undefined);
    this.debounceMs = options.localChangeDebounceMs ?? 600;
  }

  public getSnapshot = (): SyncControllerSnapshot => {
    return this.snapshot;
  };

  public subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  private update(patch: Partial<SyncControllerSnapshot>): void {
    this.snapshot = { ...this.snapshot, ...patch };
    for (const listener of this.listeners) {
      listener();
    }
  }

  public start(): void {
    if (this.started) {
      return;
    }
    this.started = true;

    this.unsubStore = this.store.subscribe('/', (event) => {
      if (event.source === 'local') {
        this.scheduleSync();
      }
    });

    this.windowTarget?.addEventListener('online', this.handleOnline);
    this.windowTarget?.addEventListener('offline', this.handleOffline);
    this.documentTarget?.addEventListener('visibilitychange', this.handleVisibilityChange);
  }

  public stop(): void {
    if (!this.started) {
      return;
    }
    this.started = false;

    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
    this.unsubStore?.();
    this.unsubStore = null;

    this.windowTarget?.removeEventListener('online', this.handleOnline);
    this.windowTarget?.removeEventListener('offline', this.handleOffline);
    this.documentTarget?.removeEventListener('visibilitychange', this.handleVisibilityChange);
  }

  private scheduleSync(): void {
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
    }
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = null;
      void this.syncNow();
    }, this.debounceMs);
  }

  public async refreshQuota(): Promise<QuotaStatus | null> {
    try {
      const quota = await this.relay.getQuotaStatus();
      this.update({ quota });
      return quota;
    } catch {
      return null;
    }
  }

  public async syncNow(): Promise<void> {
    if (this.syncInFlight) {
      return this.syncInFlight;
    }

    const task = (async () => {
      this.update({ status: 'syncing', lastError: null });
      try {
        const transport = this.connectTransport
          ? await this.connectTransport()
          : await this.relay.connect([this.store.spaceDid]);
        try {
          await this.store.sync(transport);
        } finally {
          await this.relay.disconnect();
        }
        const quota = await this.relay.getQuotaStatus().catch(() => this.snapshot.quota);
        this.update({
          status: 'synced',
          lastSyncedAt: new Date().toISOString(),
          quota,
          lastError: null,
        });
      } catch (err) {
        this.update({
          status: 'error',
          lastError: err instanceof Error ? err.message : 'Sync failed.',
        });
        throw err;
      }
    })();

    this.syncInFlight = task;
    try {
      await task;
    } finally {
      this.syncInFlight = null;
    }
  }

  public async pullDropBox(): Promise<number> {
    if (!this.dropBox) {
      return 0;
    }

    const items = await this.dropBox.pullPending(this.store.spaceDid);
    this.update({ pendingDropBoxCount: items.length });

    if (!this.onDropBoxItem || items.length === 0) {
      return items.length;
    }

    let processed = 0;
    for (const item of items) {
      const accepted = await this.onDropBoxItem(item);
      if (accepted) {
        await this.dropBox.acknowledge(this.store.spaceDid, item.id);
        processed += 1;
      }
    }

    this.update({ pendingDropBoxCount: Math.max(0, items.length - processed) });
    return processed;
  }

  public async syncAndPull(): Promise<void> {
    await this.syncNow();
    if (this.dropBox) {
      const ingested = await this.pullDropBox();
      if (ingested > 0) {
        await this.syncNow();
      }
    }
  }

  /**
   * Prunes a Willow prefix locally, syncs the 0-byte tombstone to the blind seeder,
   * requests server compaction, and refreshes account quota metrics.
   */
  public async pruneAndCompact(prefix?: string): Promise<{ reclaimedBytes: number }> {
    const localResult = await this.store.prune(prefix);
    await this.syncNow();
    const serverResult = await this.relay.requestServerPrune(this.store.spaceDid, prefix);
    await this.refreshQuota();
    return {
      reclaimedBytes: Math.max(localResult.reclaimedBytes, serverResult.reclaimedBytes),
    };
  }
}
