import {
  bytesToUtf8,
  type EphemeralChannel,
  fromBase64Url,
  randomBytes,
  type SyncTransport,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';

export interface RtcIceServerConfig {
  urls: string | string[];
  username?: string;
  credential?: string;
}

export interface RtcSessionDescriptionInitLike {
  type: 'offer' | 'answer' | 'pranswer' | 'rollback';
  sdp?: string;
}

export interface RtcIceCandidateInitLike {
  candidate?: string;
  sdpMid?: string | null;
  sdpMLineIndex?: number | null;
  usernameFragment?: string | null;
}

export interface RtcDataChannelLike {
  readonly label: string;
  readonly readyState: 'connecting' | 'open' | 'closing' | 'closed';
  readonly bufferedAmount?: number;
  binaryType: string;
  onopen: (() => void) | null;
  onclose: (() => void) | null;
  onerror: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  send(data: ArrayBuffer | ArrayBufferView | string): void;
  close(): void;
}

export interface RtcPeerConnectionLike {
  readonly signalingState: string;
  readonly connectionState?: string;
  readonly iceConnectionState?: string;
  readonly remoteDescription: RtcSessionDescriptionInitLike | null;
  onicecandidate: ((event: { candidate: RtcIceCandidateInitLike | { toJSON(): RtcIceCandidateInitLike } | null }) => void) | null;
  ondatachannel: ((event: { channel: RtcDataChannelLike }) => void) | null;
  onconnectionstatechange: (() => void) | null;
  oniceconnectionstatechange: (() => void) | null;
  createDataChannel(label: string, options?: { ordered?: boolean }): RtcDataChannelLike;
  createOffer(): Promise<RtcSessionDescriptionInitLike>;
  createAnswer(): Promise<RtcSessionDescriptionInitLike>;
  setLocalDescription(description: RtcSessionDescriptionInitLike): Promise<void>;
  setRemoteDescription(description: RtcSessionDescriptionInitLike): Promise<void>;
  addIceCandidate(candidate: RtcIceCandidateInitLike): Promise<void>;
  close(): void;
}

export type RtcPeerConnectionFactory = (config: {
  iceServers: RtcIceServerConfig[];
}) => RtcPeerConnectionLike;

export type WebRtcP2pState = 'unavailable' | 'idle' | 'connecting' | 'connected';

export interface WebRtcP2pStatus {
  state: WebRtcP2pState;
  connectedPeerCount: number;
}

export interface WebRtcP2pTransportOptions {
  spaceDid: string;
  ephemeral: EphemeralChannel;
  /** Optional custom ICE servers; defaults to Cloudflare STUN. Pass [] for host/LAN-only. */
  iceServers?: RtcIceServerConfig[];
  /** EphemeralChannel topic used for SDP/ICE signaling. Default: 'webrtc.signal'. */
  signalTopic?: string;
  /** Optional deterministic peerId (random 12-byte base64url token if omitted). */
  peerId?: string;
  /** Maximum simultaneous WebRTC peer connections per Space (default: 16). */
  maxPeers?: number;
  /** Injectable RTCPeerConnection constructor/factory for testing or custom runtimes. */
  rtcPeerConnectionFactory?: RtcPeerConnectionFactory;
  /** Max payload bytes per DataChannel chunk. Default: 16000. */
  maxChunkBytes?: number;
}

export const DEFAULT_WEBRTC_ICE_SERVERS: readonly RtcIceServerConfig[] = [
  { urls: 'stun:stun.cloudflare.com:3478' },
];

export const WEBRTC_SIGNAL_TOPIC = 'webrtc.signal';
const DATA_CHANNEL_LABEL = 'molecular-sync';
const PACKET_VERSION = 1;
const PACKET_HEADER_BYTES = 13;
const PACKET_KIND_SYNC = 1;
const PACKET_KIND_EPHEMERAL = 2;
const PACKET_KIND_DIRECT_BINARY = 3;
const DEFAULT_MAX_CHUNK_BYTES = 16_000;
const MAX_CHUNKS_PER_MESSAGE = 256;
const REASSEMBLY_TTL_MS = 30_000;

type SignalMessage =
  | { v: 1; type: 'announce'; from: string; to?: string }
  | { v: 1; type: 'offer'; from: string; to: string; sdp: string }
  | { v: 1; type: 'answer'; from: string; to: string; sdp: string }
  | { v: 1; type: 'ice'; from: string; to: string; candidate: RtcIceCandidateInitLike }
  | { v: 1; type: 'bye'; from: string };

interface InFlightAssembly {
  kind: number;
  totalChunks: number;
  receivedCount: number;
  chunks: Array<Uint8Array | null>;
  updatedAt: number;
}

interface PeerEntry {
  remotePeerId: string;
  pc: RtcPeerConnectionLike;
  dc: RtcDataChannelLike | null;
  pendingIce: RtcIceCandidateInitLike[];
  assemblies: Map<number, InFlightAssembly>;
  makingOffer: boolean;
}

function defaultRtcPeerConnectionFactory(): RtcPeerConnectionFactory | null {
  const Ctor = (globalThis as unknown as { RTCPeerConnection?: new (cfg: unknown) => RtcPeerConnectionLike })
    .RTCPeerConnection;
  if (typeof Ctor !== 'function') {
    return null;
  }
  return (config) => new Ctor(config);
}

function parseSignalMessage(bytes: Uint8Array): SignalMessage | null {
  let raw: unknown;
  try {
    raw = JSON.parse(bytesToUtf8(bytes));
  } catch {
    return null;
  }
  if (!raw || typeof raw !== 'object') {
    return null;
  }
  const msg = raw as Record<string, unknown>;
  if (msg.v !== 1 || typeof msg.from !== 'string' || msg.from.length === 0 || msg.from.length > 128) {
    return null;
  }

  if (msg.type === 'announce') {
    if (msg.to !== undefined && typeof msg.to !== 'string') {
      return null;
    }
    return { v: 1, type: 'announce', from: msg.from, ...(msg.to ? { to: msg.to } : {}) };
  }
  if (msg.type === 'bye') {
    return { v: 1, type: 'bye', from: msg.from };
  }
  if (typeof msg.to !== 'string' || msg.to.length === 0) {
    return null;
  }
  if ((msg.type === 'offer' || msg.type === 'answer') && typeof msg.sdp === 'string' && msg.sdp.length > 0) {
    return { v: 1, type: msg.type, from: msg.from, to: msg.to, sdp: msg.sdp };
  }
  if (msg.type === 'ice' && msg.candidate && typeof msg.candidate === 'object') {
    return {
      v: 1,
      type: 'ice',
      from: msg.from,
      to: msg.to,
      candidate: msg.candidate as RtcIceCandidateInitLike,
    };
  }
  return null;
}

function encodeChunks(
  kind: number,
  messageId: number,
  payload: Uint8Array,
  maxChunkBytes: number,
): Uint8Array[] {
  const totalChunks = Math.max(1, Math.ceil(payload.byteLength / maxChunkBytes));
  if (totalChunks > MAX_CHUNKS_PER_MESSAGE) {
    throw new Error(
      `WebRTC payload exceeds maximum chunk limit (${totalChunks} > ${MAX_CHUNKS_PER_MESSAGE}).`,
    );
  }
  const packets: Uint8Array[] = [];
  for (let i = 0; i < totalChunks; i += 1) {
    const start = i * maxChunkBytes;
    const end = Math.min(payload.byteLength, start + maxChunkBytes);
    const slice = payload.subarray(start, end);
    const packet = new Uint8Array(PACKET_HEADER_BYTES + slice.byteLength);
    const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
    packet[0] = PACKET_VERSION;
    packet[1] = kind;
    view.setUint32(2, messageId >>> 0, false);
    view.setUint16(6, i, false);
    view.setUint16(8, totalChunks, false);
    packet.set(slice, PACKET_HEADER_BYTES);
    packets.push(packet);
  }
  return packets;
}

function toUint8Array(data: unknown): Uint8Array | null {
  if (data instanceof Uint8Array) {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return null;
}

/**
 * Optional direct WebRTC DataChannel P2P transport layered on top of EphemeralChannel
 * SDP/ICE signaling (Stage 6.5).
 *
 * Implements SyncTransport (`kind: 'webrtc'`) with transparent chunking and graceful
 * fallback: if RTCPeerConnection is unavailable or NAT traversal fails, peers remain
 * on the WebSocket relay without errors.
 */
export const DEFAULT_MAX_WEBRTC_PEERS = 16;

export class WebRtcP2pTransport implements SyncTransport {
  public readonly id: string;
  public readonly kind = 'webrtc' as const;
  public readonly peerId: string;

  private readonly ephemeral: EphemeralChannel;
  private readonly iceServers: RtcIceServerConfig[];
  private readonly signalTopic: string;
  private readonly rtcFactory: RtcPeerConnectionFactory | null;
  private readonly maxChunkBytes: number;
  private readonly maxPeers: number;

  private readonly peers = new Map<string, PeerEntry>();
  private readonly frameListeners = new Set<(frame: Uint8Array) => void>();
  private readonly ephemeralListeners = new Map<
    string,
    Set<(bytes: Uint8Array, peerId: string) => void>
  >();
  private readonly directListeners = new Map<
    string,
    Set<(bytes: Uint8Array, peerId: string) => void>
  >();
  private readonly statusListeners = new Set<(status: WebRtcP2pStatus) => void>();
  private readonly errorListeners = new Set<(error: Error) => void>();

  private unsubSignal: (() => void) | null = null;
  private started = false;
  private closed = false;
  private nextMessageId = 1;
  private status: WebRtcP2pStatus;

  constructor(options: WebRtcP2pTransportOptions) {
    this.id = `webrtc-p2p:${options.spaceDid}`;
    this.peerId = options.peerId ?? toBase64Url(randomBytes(12));
    this.ephemeral = options.ephemeral;
    this.iceServers = options.iceServers ?? [...DEFAULT_WEBRTC_ICE_SERVERS];
    this.signalTopic = options.signalTopic ?? WEBRTC_SIGNAL_TOPIC;
    this.rtcFactory = options.rtcPeerConnectionFactory ?? defaultRtcPeerConnectionFactory();
    this.maxChunkBytes = Math.max(1024, options.maxChunkBytes ?? DEFAULT_MAX_CHUNK_BYTES);
    this.maxPeers = Math.max(1, Math.floor(options.maxPeers ?? DEFAULT_MAX_WEBRTC_PEERS));
    this.status = {
      state: this.rtcFactory ? 'idle' : 'unavailable',
      connectedPeerCount: 0,
    };
  }

  public getStatus(): WebRtcP2pStatus {
    return this.status;
  }

  public getConnectedPeerIds(): string[] {
    const ids: string[] = [];
    for (const [remotePeerId, entry] of this.peers.entries()) {
      if (entry.dc && entry.dc.readyState === 'open') {
        ids.push(remotePeerId);
      }
    }
    return ids;
  }

  public getPeerBufferedAmount(remotePeerId: string): number {
    const entry = this.peers.get(remotePeerId);
    if (!entry?.dc || entry.dc.readyState !== 'open') {
      return 0;
    }
    return typeof entry.dc.bufferedAmount === 'number' ? entry.dc.bufferedAmount : 0;
  }

  public onStatusChange(listener: (status: WebRtcP2pStatus) => void): () => void {
    this.statusListeners.add(listener);
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  public async start(): Promise<void> {
    if (this.closed || this.started) {
      return;
    }
    if (!this.rtcFactory) {
      this.updateStatus();
      return;
    }
    this.started = true;
    this.unsubSignal = this.ephemeral.subscribe(this.signalTopic, (bytes) => {
      void this.handleSignal(bytes);
    });
    await this.publishSignal({ v: 1, type: 'announce', from: this.peerId });
    this.updateStatus();
  }

  public async send(frame: Uint8Array): Promise<void> {
    if (this.closed) {
      return;
    }
    this.broadcastPacket(PACKET_KIND_SYNC, frame);
  }

  /**
   * Sends an ephemeral topic payload directly to all open WebRTC peers.
   * Returns true if delivered to at least one direct peer.
   */
  public sendEphemeral(topic: string, bytes: Uint8Array): boolean {
    if (this.closed) {
      return false;
    }
    const envelope = utf8ToBytes(
      JSON.stringify({
        topic,
        payloadBase64: toBase64Url(bytes),
      }),
    );
    return this.broadcastPacket(PACKET_KIND_EPHEMERAL, envelope) > 0;
  }

  public onFrame(listener: (frame: Uint8Array) => void): () => void {
    this.frameListeners.add(listener);
    return () => {
      this.frameListeners.delete(listener);
    };
  }

  public onEphemeral(
    topic: string,
    listener: (bytes: Uint8Array, peerId: string) => void,
  ): () => void {
    let set = this.ephemeralListeners.get(topic);
    if (!set) {
      set = new Set();
      this.ephemeralListeners.set(topic, set);
    }
    set.add(listener);
    return () => {
      const current = this.ephemeralListeners.get(topic);
      if (current) {
        current.delete(listener);
        if (current.size === 0) {
          this.ephemeralListeners.delete(topic);
        }
      }
    };
  }

  /**
   * Sends a binary topic payload directly to a single connected WebRTC peer
   * without base64 overhead (used for P2P file chunking and direct RPCs).
   * Returns true if queued onto the peer's open DataChannel.
   */
  public sendToPeer(remotePeerId: string, topic: string, bytes: Uint8Array): boolean {
    if (this.closed) {
      return false;
    }
    const entry = this.peers.get(remotePeerId);
    if (!entry?.dc || entry.dc.readyState !== 'open') {
      return false;
    }
    const topicBytes = utf8ToBytes(topic);
    if (topicBytes.byteLength === 0 || topicBytes.byteLength > 0xffff) {
      return false;
    }
    const payload = new Uint8Array(2 + topicBytes.byteLength + bytes.byteLength);
    const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    view.setUint16(0, topicBytes.byteLength, false);
    payload.set(topicBytes, 2);
    payload.set(bytes, 2 + topicBytes.byteLength);

    const messageId = this.nextMessageId;
    this.nextMessageId = (this.nextMessageId + 1) >>> 0;
    const chunks = encodeChunks(PACKET_KIND_DIRECT_BINARY, messageId, payload, this.maxChunkBytes);
    try {
      for (const chunk of chunks) {
        entry.dc.send(chunk);
      }
      return true;
    } catch {
      return false;
    }
  }

  public onDirectMessage(
    topic: string,
    listener: (bytes: Uint8Array, peerId: string) => void,
  ): () => void {
    let set = this.directListeners.get(topic);
    if (!set) {
      set = new Set();
      this.directListeners.set(topic, set);
    }
    set.add(listener);
    return () => {
      const current = this.directListeners.get(topic);
      if (current) {
        current.delete(listener);
        if (current.size === 0) {
          this.directListeners.delete(topic);
        }
      }
    };
  }

  public onError(listener: (error: Error) => void): () => void {
    this.errorListeners.add(listener);
    return () => {
      this.errorListeners.delete(listener);
    };
  }

  public async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    if (this.started) {
      await this.publishSignal({ v: 1, type: 'bye', from: this.peerId }).catch(() => {});
    }
    this.unsubSignal?.();
    this.unsubSignal = null;

    for (const remotePeerId of [...this.peers.keys()]) {
      this.teardownPeer(remotePeerId);
    }
    this.frameListeners.clear();
    this.ephemeralListeners.clear();
    this.directListeners.clear();
    this.errorListeners.clear();
    this.updateStatus();
    this.statusListeners.clear();
  }

  private broadcastPacket(kind: number, payload: Uint8Array): number {
    const openChannels: RtcDataChannelLike[] = [];
    for (const entry of this.peers.values()) {
      if (entry.dc && entry.dc.readyState === 'open') {
        openChannels.push(entry.dc);
      }
    }
    if (openChannels.length === 0) {
      return 0;
    }

    const messageId = this.nextMessageId;
    this.nextMessageId = (this.nextMessageId + 1) >>> 0;
    const chunks = encodeChunks(kind, messageId, payload, this.maxChunkBytes);

    let delivered = 0;
    for (const dc of openChannels) {
      try {
        for (const chunk of chunks) {
          dc.send(chunk);
        }
        delivered += 1;
      } catch {
        // Ignore transient channel close; WS relay remains authoritative.
      }
    }
    return delivered;
  }

  private async publishSignal(msg: SignalMessage): Promise<void> {
    try {
      await this.ephemeral.publish(this.signalTopic, utf8ToBytes(JSON.stringify(msg)));
    } catch {
      // Signaling failure is non-fatal; peer stays on WebSocket relay.
    }
  }

  private isPoliteFor(remotePeerId: string): boolean {
    return this.peerId < remotePeerId;
  }

  private getOrCreatePeer(remotePeerId: string, createChannel: boolean): PeerEntry | null {
    const existing = this.peers.get(remotePeerId);
    if (existing) {
      return existing;
    }
    if (!this.rtcFactory || this.closed) {
      return null;
    }
    if (this.peers.size >= this.maxPeers) {
      return null;
    }

    const pc = this.rtcFactory({ iceServers: this.iceServers });
    const entry: PeerEntry = {
      remotePeerId,
      pc,
      dc: null,
      pendingIce: [],
      assemblies: new Map(),
      makingOffer: false,
    };
    this.peers.set(remotePeerId, entry);

    pc.onicecandidate = (event) => {
      if (!event.candidate || this.closed) {
        return;
      }
      const cand =
        typeof (event.candidate as { toJSON?: unknown }).toJSON === 'function'
          ? (event.candidate as { toJSON(): RtcIceCandidateInitLike }).toJSON()
          : (event.candidate as RtcIceCandidateInitLike);
      void this.publishSignal({
        v: 1,
        type: 'ice',
        from: this.peerId,
        to: remotePeerId,
        candidate: cand,
      });
    };

    pc.ondatachannel = (event) => {
      this.attachDataChannel(entry, event.channel);
    };

    const handleStateChange = () => {
      const connState = pc.connectionState ?? pc.iceConnectionState;
      if (connState === 'failed' || connState === 'closed') {
        this.teardownPeer(remotePeerId);
        return;
      }
      this.updateStatus();
    };
    pc.onconnectionstatechange = handleStateChange;
    pc.oniceconnectionstatechange = handleStateChange;

    if (createChannel) {
      const dc = pc.createDataChannel(DATA_CHANNEL_LABEL, { ordered: true });
      this.attachDataChannel(entry, dc);
    }

    this.updateStatus();
    return entry;
  }

  private attachDataChannel(entry: PeerEntry, dc: RtcDataChannelLike): void {
    entry.dc = dc;
    try {
      dc.binaryType = 'arraybuffer';
    } catch {
      // Some mocks or environments may not allow setting binaryType.
    }

    dc.onopen = () => {
      this.updateStatus();
    };
    dc.onclose = () => {
      if (entry.dc === dc) {
        entry.dc = null;
      }
      this.updateStatus();
    };
    dc.onerror = () => {
      this.updateStatus();
    };
    dc.onmessage = (event) => {
      this.handleDataChannelMessage(entry, event.data);
    };

    if (dc.readyState === 'open') {
      this.updateStatus();
    }
  }

  private handleDataChannelMessage(entry: PeerEntry, rawData: unknown): void {
    const packet = toUint8Array(rawData);
    if (!packet || packet.byteLength < PACKET_HEADER_BYTES) {
      return;
    }
    if (packet[0] !== PACKET_VERSION) {
      return;
    }
    const kind = packet[1]!;
    const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
    const messageId = view.getUint32(2, false);
    const chunkIndex = view.getUint16(6, false);
    const totalChunks = view.getUint16(8, false);
    if (totalChunks === 0 || totalChunks > MAX_CHUNKS_PER_MESSAGE || chunkIndex >= totalChunks) {
      return;
    }

    const body = packet.subarray(PACKET_HEADER_BYTES);
    let assembled: Uint8Array | null = null;

    if (totalChunks === 1) {
      assembled = body.slice();
    } else {
      const now = Date.now();
      for (const [id, inflight] of entry.assemblies.entries()) {
        if (now - inflight.updatedAt > REASSEMBLY_TTL_MS) {
          entry.assemblies.delete(id);
        }
      }

      let assembly = entry.assemblies.get(messageId);
      if (!assembly) {
        assembly = {
          kind,
          totalChunks,
          receivedCount: 0,
          chunks: new Array<Uint8Array | null>(totalChunks).fill(null),
          updatedAt: now,
        };
        entry.assemblies.set(messageId, assembly);
      }
      if (assembly.totalChunks !== totalChunks || assembly.kind !== kind) {
        return;
      }
      if (!assembly.chunks[chunkIndex]) {
        assembly.chunks[chunkIndex] = body.slice();
        assembly.receivedCount += 1;
        assembly.updatedAt = now;
      }
      if (assembly.receivedCount === assembly.totalChunks) {
        entry.assemblies.delete(messageId);
        let totalLen = 0;
        for (const c of assembly.chunks) {
          totalLen += c ? c.byteLength : 0;
        }
        const merged = new Uint8Array(totalLen);
        let offset = 0;
        for (const c of assembly.chunks) {
          if (c) {
            merged.set(c, offset);
            offset += c.byteLength;
          }
        }
        assembled = merged;
      }
    }

    if (!assembled) {
      return;
    }

    if (kind === PACKET_KIND_SYNC) {
      for (const listener of [...this.frameListeners]) {
        listener(assembled.slice());
      }
      return;
    }

    if (kind === PACKET_KIND_EPHEMERAL) {
      try {
        const parsed = JSON.parse(bytesToUtf8(assembled)) as {
          topic?: unknown;
          payloadBase64?: unknown;
        };
        if (typeof parsed.topic === 'string' && typeof parsed.payloadBase64 === 'string') {
          const payload = fromBase64Url(parsed.payloadBase64);
          const listeners = this.ephemeralListeners.get(parsed.topic);
          if (listeners) {
            for (const listener of [...listeners]) {
              listener(payload.slice(), entry.remotePeerId);
            }
          }
        }
      } catch {
        // Ignore malformed ephemeral packet
      }
      return;
    }

    if (kind === PACKET_KIND_DIRECT_BINARY) {
      if (assembled.byteLength < 2) {
        return;
      }
      const dv = new DataView(assembled.buffer, assembled.byteOffset, assembled.byteLength);
      const topicLen = dv.getUint16(0, false);
      if (topicLen === 0 || 2 + topicLen > assembled.byteLength) {
        return;
      }
      const topic = bytesToUtf8(assembled.subarray(2, 2 + topicLen));
      const payload = assembled.subarray(2 + topicLen);
      const listeners = this.directListeners.get(topic);
      if (listeners) {
        for (const listener of [...listeners]) {
          listener(payload.slice(), entry.remotePeerId);
        }
      }
    }
  }

  private async handleSignal(bytes: Uint8Array): Promise<void> {
    if (this.closed) {
      return;
    }
    const msg = parseSignalMessage(bytes);
    if (!msg || msg.from === this.peerId) {
      return;
    }

    if (msg.type === 'bye') {
      this.teardownPeer(msg.from);
      return;
    }

    if (msg.type === 'announce') {
      if (msg.to && msg.to !== this.peerId) {
        return;
      }
      const existing = this.peers.get(msg.from);
      if (existing && existing.dc?.readyState === 'open') {
        return;
      }
      if (!existing && this.peers.size >= this.maxPeers) {
        return;
      }
      if (!this.isPoliteFor(msg.from)) {
        // Impolite peer initiates the offer.
        await this.initiateOffer(msg.from);
      } else if (!msg.to) {
        // Polite peer replies with a targeted announce so the initiator can send an offer.
        await this.publishSignal({
          v: 1,
          type: 'announce',
          from: this.peerId,
          to: msg.from,
        });
      }
      return;
    }

    if (msg.to !== this.peerId) {
      return;
    }

    if (msg.type === 'offer') {
      await this.handleOffer(msg.from, msg.sdp);
      return;
    }

    if (msg.type === 'answer') {
      await this.handleAnswer(msg.from, msg.sdp);
      return;
    }

    if (msg.type === 'ice') {
      await this.handleIce(msg.from, msg.candidate);
    }
  }

  private async initiateOffer(remotePeerId: string): Promise<void> {
    const entry = this.getOrCreatePeer(remotePeerId, true);
    if (!entry || entry.makingOffer) {
      return;
    }
    entry.makingOffer = true;
    try {
      const offer = await entry.pc.createOffer();
      if (this.closed || !offer.sdp) {
        return;
      }
      await entry.pc.setLocalDescription(offer);
      await this.publishSignal({
        v: 1,
        type: 'offer',
        from: this.peerId,
        to: remotePeerId,
        sdp: offer.sdp,
      });
    } catch {
      this.teardownPeer(remotePeerId);
    } finally {
      entry.makingOffer = false;
    }
  }

  private async handleOffer(remotePeerId: string, sdp: string): Promise<void> {
    const entry = this.getOrCreatePeer(remotePeerId, false);
    if (!entry) {
      return;
    }

    const offerCollision = entry.makingOffer || entry.pc.signalingState !== 'stable';
    if (offerCollision && !this.isPoliteFor(remotePeerId)) {
      return;
    }

    try {
      await entry.pc.setRemoteDescription({ type: 'offer', sdp });
      await this.flushPendingIce(entry);
      const answer = await entry.pc.createAnswer();
      if (this.closed || !answer.sdp) {
        return;
      }
      await entry.pc.setLocalDescription(answer);
      await this.publishSignal({
        v: 1,
        type: 'answer',
        from: this.peerId,
        to: remotePeerId,
        sdp: answer.sdp,
      });
    } catch {
      this.teardownPeer(remotePeerId);
    }
  }

  private async handleAnswer(remotePeerId: string, sdp: string): Promise<void> {
    const entry = this.peers.get(remotePeerId);
    if (!entry) {
      return;
    }
    try {
      await entry.pc.setRemoteDescription({ type: 'answer', sdp });
      await this.flushPendingIce(entry);
    } catch {
      this.teardownPeer(remotePeerId);
    }
  }

  private async handleIce(remotePeerId: string, candidate: RtcIceCandidateInitLike): Promise<void> {
    const entry = this.peers.get(remotePeerId);
    if (!entry) {
      return;
    }
    if (!entry.pc.remoteDescription) {
      entry.pendingIce.push(candidate);
      return;
    }
    try {
      await entry.pc.addIceCandidate(candidate);
    } catch {
      // Ignore stale or incompatible ICE candidates
    }
  }

  private async flushPendingIce(entry: PeerEntry): Promise<void> {
    while (entry.pendingIce.length > 0) {
      const candidate = entry.pendingIce.shift();
      if (!candidate) {
        continue;
      }
      try {
        await entry.pc.addIceCandidate(candidate);
      } catch {
        // Ignore stale candidates
      }
    }
  }

  private teardownPeer(remotePeerId: string): void {
    const entry = this.peers.get(remotePeerId);
    if (!entry) {
      return;
    }
    this.peers.delete(remotePeerId);
    try {
      entry.dc?.close();
    } catch {
      // Ignore close errors
    }
    try {
      entry.pc.close();
    } catch {
      // Ignore close errors
    }
    entry.assemblies.clear();
    this.updateStatus();
  }

  private updateStatus(): void {
    let nextState: WebRtcP2pState;
    let connectedPeerCount = 0;

    if (!this.rtcFactory) {
      nextState = 'unavailable';
    } else if (this.closed) {
      nextState = 'idle';
    } else {
      for (const entry of this.peers.values()) {
        if (entry.dc && entry.dc.readyState === 'open') {
          connectedPeerCount += 1;
        }
      }
      if (connectedPeerCount > 0) {
        nextState = 'connected';
      } else if (this.peers.size > 0) {
        nextState = 'connecting';
      } else {
        nextState = 'idle';
      }
    }

    if (
      nextState === this.status.state &&
      connectedPeerCount === this.status.connectedPeerCount
    ) {
      return;
    }
    this.status = { state: nextState, connectedPeerCount };
    for (const listener of [...this.statusListeners]) {
      listener(this.status);
    }
  }
}
