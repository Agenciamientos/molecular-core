import {
  bytesToUtf8,
  type EphemeralChannel,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';
import * as Y from 'yjs';

import { applyMinimalTextDiff } from './docs-app.js';

export const DOCS_YJS_EPHEMERAL_TOPIC = 'docs.yjs';
const PRESENCE_TTL_MS = 15_000;
const PRESENCE_HEARTBEAT_MS = 5_000;

export interface DocEditorPresence {
  peerId: string;
  label: string;
  lastSeenMs: number;
}

export interface DocCrdtSessionOptions {
  docId: string;
  initialYjsStateBase64?: string;
  initialBody?: string;
  ephemeral?: EphemeralChannel | null;
  peerLabel?: string;
  peerId?: string;
}

type YjsEphemeralMessage =
  | { v: 1; type: 'update'; docId: string; peerId: string; updateBase64: string }
  | { v: 1; type: 'sync-req'; docId: string; peerId: string; stateVectorBase64: string }
  | { v: 1; type: 'sync-res'; docId: string; peerId: string; to: string; updateBase64: string }
  | { v: 1; type: 'presence'; docId: string; peerId: string; label: string }
  | { v: 1; type: 'leave'; docId: string; peerId: string };

/**
 * Live Yjs CRDT editing session for a single collaborative document.
 *
 * Syncs incremental character-level Yjs updates and active-editor presence over
 * `EphemeralChannel` in real time, and exports compacted Yjs state snapshots for
 * encrypted Willow persistence.
 */
export class DocCrdtSession {
  public readonly docId: string;
  public readonly peerId: string;

  private readonly ydoc: Y.Doc;
  private readonly ytext: Y.Text;
  private readonly ephemeral: EphemeralChannel | null;
  private readonly peerLabel: string;

  private readonly textListeners = new Set<(text: string, isRemote: boolean) => void>();
  private readonly presenceListeners = new Set<(peers: DocEditorPresence[]) => void>();
  private readonly remotePeers = new Map<string, DocEditorPresence>();

  private unsubEphemeral: (() => void) | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private closed = false;

  constructor(options: DocCrdtSessionOptions) {
    this.docId = options.docId;
    this.peerId = options.peerId ?? toBase64Url(randomBytes(8));
    this.ephemeral = options.ephemeral ?? null;
    this.peerLabel = options.peerLabel?.trim() || 'Member';
    this.ydoc = new Y.Doc();
    this.ytext = this.ydoc.getText('body');

    if (options.initialYjsStateBase64) {
      Y.applyUpdate(this.ydoc, fromBase64Url(options.initialYjsStateBase64), 'init');
    } else if (options.initialBody) {
      this.ydoc.transact(() => {
        this.ytext.insert(0, options.initialBody!);
      }, 'init');
    }

    this.ydoc.on('update', (update: Uint8Array, origin: unknown) => {
      if (this.closed) return;
      const isRemote = origin === 'remote' || origin === 'willow';
      if (origin === 'local') {
        void this.publishMessage({
          v: 1,
          type: 'update',
          docId: this.docId,
          peerId: this.peerId,
          updateBase64: toBase64Url(update),
        });
      }
      if (origin !== 'init') {
        const text = this.ytext.toString();
        for (const listener of [...this.textListeners]) {
          listener(text, isRemote);
        }
      }
    });
  }

  public start(): void {
    if (this.closed || !this.ephemeral || this.unsubEphemeral) {
      return;
    }
    this.unsubEphemeral = this.ephemeral.subscribe(DOCS_YJS_EPHEMERAL_TOPIC, (bytes) => {
      this.handleEphemeralMessage(bytes);
    });

    // Request any missing updates from peers currently editing this doc
    const sv = Y.encodeStateVector(this.ydoc);
    void this.publishMessage({
      v: 1,
      type: 'sync-req',
      docId: this.docId,
      peerId: this.peerId,
      stateVectorBase64: toBase64Url(sv),
    });
    void this.publishPresence();

    this.heartbeatTimer = setInterval(() => {
      if (this.closed) return;
      this.pruneStalePresence();
      void this.publishPresence();
    }, PRESENCE_HEARTBEAT_MS);
  }

  public getText(): string {
    return this.ytext.toString();
  }

  public applyLocalTextChange(nextText: string): boolean {
    if (this.closed) {
      return false;
    }
    return applyMinimalTextDiff(this.ytext, nextText, 'local');
  }

  /**
   * Merges an updated Willow snapshot from another peer into this live Y.Doc.
   */
  public applyWillowSnapshot(yjsStateBase64: string): void {
    if (this.closed || !yjsStateBase64) {
      return;
    }
    try {
      Y.applyUpdate(this.ydoc, fromBase64Url(yjsStateBase64), 'willow');
    } catch {
      // Ignore malformed snapshot
    }
  }

  public exportCompactedState(): { body: string; yjsStateBase64: string } {
    return {
      body: this.ytext.toString(),
      yjsStateBase64: toBase64Url(Y.encodeStateAsUpdate(this.ydoc)),
    };
  }

  public getActiveRemoteEditors(): DocEditorPresence[] {
    this.pruneStalePresence(false);
    return [...this.remotePeers.values()];
  }

  public onTextChange(listener: (text: string, isRemote: boolean) => void): () => void {
    this.textListeners.add(listener);
    return () => {
      this.textListeners.delete(listener);
    };
  }

  public onPresenceChange(listener: (peers: DocEditorPresence[]) => void): () => void {
    this.presenceListeners.add(listener);
    return () => {
      this.presenceListeners.delete(listener);
    };
  }

  public close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    if (this.ephemeral && this.unsubEphemeral) {
      void this.publishMessage({
        v: 1,
        type: 'leave',
        docId: this.docId,
        peerId: this.peerId,
      });
    }
    this.unsubEphemeral?.();
    this.unsubEphemeral = null;
    this.textListeners.clear();
    this.presenceListeners.clear();
    this.remotePeers.clear();
    this.ydoc.destroy();
  }

  private async publishPresence(): Promise<void> {
    await this.publishMessage({
      v: 1,
      type: 'presence',
      docId: this.docId,
      peerId: this.peerId,
      label: this.peerLabel,
    });
  }

  private async publishMessage(msg: YjsEphemeralMessage): Promise<void> {
    if (!this.ephemeral) return;
    try {
      await this.ephemeral.publish(DOCS_YJS_EPHEMERAL_TOPIC, utf8ToBytes(JSON.stringify(msg)));
    } catch {
      // Ephemeral publish is best-effort; Willow snapshot remains authoritative
    }
  }

  private handleEphemeralMessage(bytes: Uint8Array): void {
    if (this.closed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(bytesToUtf8(bytes));
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object') return;
    const msg = parsed as Partial<YjsEphemeralMessage>;
    if (msg.v !== 1 || msg.docId !== this.docId || !msg.peerId || msg.peerId === this.peerId) {
      return;
    }

    if (msg.type === 'update' && typeof msg.updateBase64 === 'string') {
      try {
        Y.applyUpdate(this.ydoc, fromBase64Url(msg.updateBase64), 'remote');
      } catch {
        // Ignore corrupt update
      }
      return;
    }

    if (msg.type === 'sync-req' && typeof msg.stateVectorBase64 === 'string') {
      try {
        const remoteSv = fromBase64Url(msg.stateVectorBase64);
        const diff = Y.encodeStateAsUpdate(this.ydoc, remoteSv);
        if (diff.byteLength > 2) {
          void this.publishMessage({
            v: 1,
            type: 'sync-res',
            docId: this.docId,
            peerId: this.peerId,
            to: msg.peerId,
            updateBase64: toBase64Url(diff),
          });
        }
        void this.publishPresence();
      } catch {
        // Ignore malformed state vector
      }
      return;
    }

    if (
      msg.type === 'sync-res' &&
      msg.to === this.peerId &&
      typeof msg.updateBase64 === 'string'
    ) {
      try {
        Y.applyUpdate(this.ydoc, fromBase64Url(msg.updateBase64), 'remote');
      } catch {
        // Ignore corrupt sync response
      }
      return;
    }

    if (msg.type === 'presence' && typeof msg.label === 'string') {
      this.remotePeers.set(msg.peerId, {
        peerId: msg.peerId,
        label: msg.label.slice(0, 80),
        lastSeenMs: Date.now(),
      });
      this.notifyPresence();
      return;
    }

    if (msg.type === 'leave') {
      if (this.remotePeers.delete(msg.peerId)) {
        this.notifyPresence();
      }
    }
  }

  private pruneStalePresence(notify = true): void {
    const now = Date.now();
    let changed = false;
    for (const [peerId, info] of this.remotePeers.entries()) {
      if (now - info.lastSeenMs > PRESENCE_TTL_MS) {
        this.remotePeers.delete(peerId);
        changed = true;
      }
    }
    if (changed && notify) {
      this.notifyPresence();
    }
  }

  private notifyPresence(): void {
    const list = [...this.remotePeers.values()];
    for (const listener of [...this.presenceListeners]) {
      listener(list);
    }
  }
}
