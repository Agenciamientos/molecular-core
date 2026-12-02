import { bytesToUtf8, type EphemeralChannel, utf8ToBytes } from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  type RtcDataChannelLike,
  type RtcIceCandidateInitLike,
  type RtcPeerConnectionLike,
  type RtcSessionDescriptionInitLike,
  WebRtcP2pTransport,
} from '../src/index.js';

/**
 * In-memory EphemeralChannel pub/sub hub simulating /ws/sync fan-out between peers.
 */
class MockEphemeralHub {
  private readonly members = new Set<{
    id: string;
    listeners: Map<string, Set<(bytes: Uint8Array, peerDid?: string) => void>>;
  }>();

  public createChannel(id: string): EphemeralChannel {
    const member = {
      id,
      listeners: new Map<string, Set<(bytes: Uint8Array, peerDid?: string) => void>>(),
    };
    this.members.add(member);

    return {
      publish: async (topic: string, bytes: Uint8Array): Promise<void> => {
        for (const peer of this.members) {
          if (peer === member) continue;
          const set = peer.listeners.get(topic);
          if (!set) continue;
          for (const listener of [...set]) {
            // Deliver asynchronously like a real WebSocket relay.
            queueMicrotask(() => listener(bytes.slice(), member.id));
          }
        }
      },
      subscribe: (
        topic: string,
        listener: (bytes: Uint8Array, peerDid?: string) => void,
      ): (() => void) => {
        let set = member.listeners.get(topic);
        if (!set) {
          set = new Set();
          member.listeners.set(topic, set);
        }
        set.add(listener);
        return () => {
          member.listeners.get(topic)?.delete(listener);
        };
      },
    };
  }
}

class MockDataChannel implements RtcDataChannelLike {
  public readonly label: string;
  public readyState: 'connecting' | 'open' | 'closing' | 'closed' = 'connecting';
  public binaryType = 'arraybuffer';
  public onopen: (() => void) | null = null;
  public onclose: (() => void) | null = null;
  public onerror: ((event: unknown) => void) | null = null;
  public onmessage: ((event: { data: unknown }) => void) | null = null;
  public remote: MockDataChannel | null = null;

  constructor(label: string) {
    this.label = label;
  }

  public open(): void {
    if (this.readyState === 'open') return;
    this.readyState = 'open';
    this.onopen?.();
  }

  public send(data: ArrayBuffer | ArrayBufferView | string): void {
    if (this.readyState !== 'open' || !this.remote || this.remote.readyState !== 'open') {
      throw new Error('DataChannel is not open');
    }
    const payload =
      data instanceof Uint8Array
        ? data.slice()
        : ArrayBuffer.isView(data)
          ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice()
          : data instanceof ArrayBuffer
            ? data.slice(0)
            : data;
    const target = this.remote;
    queueMicrotask(() => {
      if (target.readyState === 'open') {
        target.onmessage?.({ data: payload });
      }
    });
  }

  public close(): void {
    if (this.readyState === 'closed') return;
    this.readyState = 'closed';
    this.onclose?.();
    if (this.remote && this.remote.readyState !== 'closed') {
      const other = this.remote;
      this.remote = null;
      other.remote = null;
      other.close();
    }
  }
}

/**
 * In-memory paired RTCPeerConnection mock that links two endpoints via SDP tokens.
 */
class MockRtcNetwork {
  private nextId = 1;
  private readonly pcs = new Map<string, MockPeerConnection>();

  public createFactory() {
    return () => {
      const id = `pc-${this.nextId++}`;
      const pc = new MockPeerConnection(id, this);
      this.pcs.set(id, pc);
      return pc;
    };
  }

  public linkPeers(offererId: string, answererId: string): void {
    const offerer = this.pcs.get(offererId);
    const answerer = this.pcs.get(answererId);
    if (!offerer || !answerer) return;

    const offererDc = offerer.localChannel;
    if (!offererDc) return;

    const answererDc = new MockDataChannel(offererDc.label);
    offererDc.remote = answererDc;
    answererDc.remote = offererDc;

    queueMicrotask(() => {
      answerer.ondatachannel?.({ channel: answererDc });
      offerer.connectionState = 'connected';
      answerer.connectionState = 'connected';
      offererDc.open();
      answererDc.open();
      offerer.onconnectionstatechange?.();
      answerer.onconnectionstatechange?.();
    });
  }
}

class MockPeerConnection implements RtcPeerConnectionLike {
  public signalingState = 'stable';
  public connectionState = 'new';
  public iceConnectionState = 'new';
  public remoteDescription: RtcSessionDescriptionInitLike | null = null;
  public onicecandidate: ((event: { candidate: RtcIceCandidateInitLike | null }) => void) | null =
    null;
  public ondatachannel: ((event: { channel: RtcDataChannelLike }) => void) | null = null;
  public onconnectionstatechange: (() => void) | null = null;
  public oniceconnectionstatechange: (() => void) | null = null;
  public localChannel: MockDataChannel | null = null;
  public receivedIceCandidates: RtcIceCandidateInitLike[] = [];

  private readonly id: string;
  private readonly network: MockRtcNetwork;

  constructor(id: string, network: MockRtcNetwork) {
    this.id = id;
    this.network = network;
  }

  public createDataChannel(label: string): RtcDataChannelLike {
    const dc = new MockDataChannel(label);
    this.localChannel = dc;
    return dc;
  }

  public async createOffer(): Promise<RtcSessionDescriptionInitLike> {
    return { type: 'offer', sdp: `mock-offer:${this.id}` };
  }

  public async createAnswer(): Promise<RtcSessionDescriptionInitLike> {
    return { type: 'answer', sdp: `mock-answer:${this.id}` };
  }

  public async setLocalDescription(description: RtcSessionDescriptionInitLike): Promise<void> {
    this.signalingState = description.type === 'offer' ? 'have-local-offer' : 'stable';
    queueMicrotask(() => {
      this.onicecandidate?.({
        candidate: { candidate: `candidate:${this.id}`, sdpMid: '0', sdpMLineIndex: 0 },
      });
    });
  }

  public async setRemoteDescription(description: RtcSessionDescriptionInitLike): Promise<void> {
    this.remoteDescription = description;
    if (description.type === 'offer') {
      this.signalingState = 'have-remote-offer';
    } else if (description.type === 'answer') {
      this.signalingState = 'stable';
      const answererId = description.sdp?.replace('mock-answer:', '') ?? '';
      this.network.linkPeers(this.id, answererId);
    }
  }

  public async addIceCandidate(candidate: RtcIceCandidateInitLike): Promise<void> {
    this.receivedIceCandidates.push(candidate);
  }

  public close(): void {
    this.connectionState = 'closed';
    this.localChannel?.close();
    this.onconnectionstatechange?.();
  }
}

async function flushAsync(ticks = 12): Promise<void> {
  for (let i = 0; i < ticks; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

describe('WebRtcP2pTransport (Stage 6.5)', () => {
  it('completes SDP/ICE signaling over EphemeralChannel and transfers chunked frames + direct ephemeral payloads', async () => {
    const hub = new MockEphemeralHub();
    const rtcNet = new MockRtcNetwork();

    const peerA = new WebRtcP2pTransport({
      spaceDid: 'did:key:z6MkSpaceTest',
      ephemeral: hub.createChannel('peer-a'),
      peerId: 'peer-a',
      rtcPeerConnectionFactory: rtcNet.createFactory(),
      maxChunkBytes: 4096,
    });

    const peerB = new WebRtcP2pTransport({
      spaceDid: 'did:key:z6MkSpaceTest',
      ephemeral: hub.createChannel('peer-b'),
      peerId: 'peer-b',
      rtcPeerConnectionFactory: rtcNet.createFactory(),
      maxChunkBytes: 4096,
    });

    const receivedFramesB: Uint8Array[] = [];
    const receivedFramesA: Uint8Array[] = [];
    const receivedTypingB: string[] = [];

    peerB.onFrame((frame) => receivedFramesB.push(frame));
    peerA.onFrame((frame) => receivedFramesA.push(frame));
    peerB.onEphemeral('typing', (bytes) => receivedTypingB.push(bytesToUtf8(bytes)));

    await peerA.start();
    await peerB.start();
    await flushAsync();

    expect(peerA.getStatus()).toEqual({ state: 'connected', connectedPeerCount: 1 });
    expect(peerB.getStatus()).toEqual({ state: 'connected', connectedPeerCount: 1 });
    expect(peerA.getConnectedPeerIds()).toEqual(['peer-b']);
    expect(peerB.getConnectedPeerIds()).toEqual(['peer-a']);

    // Direct peer-addressed binary messaging (64 KB chunk across 4 KB frames)
    const receivedDirectB: Array<{ bytes: Uint8Array; peerId: string }> = [];
    peerB.onDirectMessage('files.chunk-res', (bytes, peerId) => {
      receivedDirectB.push({ bytes, peerId });
    });
    const chunk64k = new Uint8Array(65_536);
    for (let i = 0; i < chunk64k.length; i += 1) {
      chunk64k[i] = (i * 17 + 3) & 0xff;
    }
    expect(peerA.sendToPeer('peer-b', 'files.chunk-res', chunk64k)).toBe(true);
    expect(peerA.sendToPeer('unknown-peer', 'files.chunk-res', chunk64k)).toBe(false);

    // Large binary payload spanning multiple 4 KB chunks (25 KB)
    const largePayload = new Uint8Array(25_000);
    for (let i = 0; i < largePayload.length; i += 1) {
      largePayload[i] = (i * 31) & 0xff;
    }

    await peerA.send(largePayload);
    await peerB.send(utf8ToBytes('hello-from-b'));
    const sentTyping = peerA.sendEphemeral('typing', utf8ToBytes('{"typing":true}'));
    expect(sentTyping).toBe(true);

    await flushAsync();

    expect(receivedFramesB).toHaveLength(1);
    expect(receivedFramesB[0]).toEqual(largePayload);
    expect(receivedFramesA).toHaveLength(1);
    expect(bytesToUtf8(receivedFramesA[0]!)).toBe('hello-from-b');
    expect(receivedTypingB).toEqual(['{"typing":true}']);
    expect(receivedDirectB).toHaveLength(1);
    expect(receivedDirectB[0]!.peerId).toBe('peer-a');
    expect(receivedDirectB[0]!.bytes).toEqual(chunk64k);

    // Closing peerA sends 'bye' and transitions peerB back to idle
    await peerA.close();
    await flushAsync();

    expect(peerB.getStatus()).toEqual({ state: 'idle', connectedPeerCount: 0 });
    await peerB.close();
  });

  it('gracefully falls back when RTCPeerConnection is unavailable', async () => {
    const hub = new MockEphemeralHub();
    const originalRtc = (globalThis as Record<string, unknown>).RTCPeerConnection;
    delete (globalThis as Record<string, unknown>).RTCPeerConnection;

    try {
      const transport = new WebRtcP2pTransport({
        spaceDid: 'did:key:z6MkSpaceNoRtc',
        ephemeral: hub.createChannel('no-rtc'),
      });
      expect(transport.getStatus()).toEqual({ state: 'unavailable', connectedPeerCount: 0 });
      await transport.start();
      await transport.send(utf8ToBytes('noop'));
      expect(transport.sendEphemeral('typing', utf8ToBytes('{}'))).toBe(false);
      await transport.close();
    } finally {
      if (originalRtc !== undefined) {
        (globalThis as Record<string, unknown>).RTCPeerConnection = originalRtc;
      }
    }
  });
});
