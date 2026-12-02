import type { EphemeralChannel } from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  DocCrdtSession,
  encodeInitialYjsBody,
  mergeYjsStates,
} from '../src/index.js';

class MockEphemeralHub {
  private readonly channels = new Map<
    string,
    Map<string, Set<(bytes: Uint8Array) => void>>
  >();

  public createChannel(peerId: string): EphemeralChannel {
    const topicMap = new Map<string, Set<(bytes: Uint8Array) => void>>();
    this.channels.set(peerId, topicMap);

    return {
      publish: async (topic: string, bytes: Uint8Array): Promise<void> => {
        for (const [otherId, otherTopics] of this.channels.entries()) {
          if (otherId === peerId) continue;
          const listeners = otherTopics.get(topic);
          if (listeners) {
            for (const fn of [...listeners]) {
              queueMicrotask(() => fn(bytes.slice()));
            }
          }
        }
      },
      subscribe: (topic: string, listener: (bytes: Uint8Array) => void): (() => void) => {
        let set = topicMap.get(topic);
        if (!set) {
          set = new Set();
          topicMap.set(topic, set);
        }
        set.add(listener);
        return () => {
          set?.delete(listener);
        };
      },
      close: (): void => {
        this.channels.delete(peerId);
      },
    };
  }
}

async function flushTicks(n = 8): Promise<void> {
  for (let i = 0; i < n; i += 1) {
    await new Promise((r) => setTimeout(r, 2));
  }
}

describe('DocCrdtSession (Real-time Yjs collaboration & offline merge)', () => {
  it('syncs simultaneous edits and active presence between Peer A and Peer B over EphemeralChannel', async () => {
    const hub = new MockEphemeralHub();
    const initialYjs = encodeInitialYjsBody('Header\n\nFooter');

    const sessionA = new DocCrdtSession({
      docId: 'doc-1',
      initialYjsStateBase64: initialYjs,
      ephemeral: hub.createChannel('peer-a'),
      peerId: 'peer-a',
      peerLabel: '@alice',
    });
    const sessionB = new DocCrdtSession({
      docId: 'doc-1',
      initialYjsStateBase64: initialYjs,
      ephemeral: hub.createChannel('peer-b'),
      peerId: 'peer-b',
      peerLabel: '@bob',
    });

    sessionA.start();
    sessionB.start();
    await flushTicks();

    expect(sessionA.getActiveRemoteEditors().map((p) => p.label)).toEqual(['@bob']);
    expect(sessionB.getActiveRemoteEditors().map((p) => p.label)).toEqual(['@alice']);

    // Peer A edits the top; Peer B edits the bottom concurrently
    sessionA.applyLocalTextChange('Header (edited by Alice)\n\nFooter');
    sessionB.applyLocalTextChange('Header\n\nFooter (edited by Bob)');
    await flushTicks();

    expect(sessionA.getText()).toBe('Header (edited by Alice)\n\nFooter (edited by Bob)');
    expect(sessionB.getText()).toBe(sessionA.getText());

    sessionA.close();
    await flushTicks();
    expect(sessionB.getActiveRemoteEditors()).toHaveLength(0);
    sessionB.close();
  });

  it('merges offline concurrent edits from two disconnected sessions losslessly', () => {
    const baseState = encodeInitialYjsBody('Intro\n\nConclusion');
    const offlineA = new DocCrdtSession({
      docId: 'doc-offline',
      initialYjsStateBase64: baseState,
    });
    const offlineB = new DocCrdtSession({
      docId: 'doc-offline',
      initialYjsStateBase64: baseState,
    });

    offlineA.applyLocalTextChange('Intro: added notes\n\nConclusion');
    offlineB.applyLocalTextChange('Intro\n\nConclusion: final summary');

    const snapA = offlineA.exportCompactedState();
    const snapB = offlineB.exportCompactedState();
    const merged = mergeYjsStates(snapA.yjsStateBase64, snapB.yjsStateBase64);

    expect(merged.body).toBe('Intro: added notes\n\nConclusion: final summary');
    offlineA.close();
    offlineB.close();
  });
});
