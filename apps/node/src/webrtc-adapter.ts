import type {
  RtcDataChannelLike,
  RtcIceCandidateInitLike,
  RtcIceServerConfig,
  RtcPeerConnectionFactory,
  RtcPeerConnectionLike,
  RtcSessionDescriptionInitLike,
} from '@molecular/shims';
import {
  type RTCDataChannel as WeriftDataChannel,
  RTCPeerConnection as WeriftPeerConnection,
  type RTCSessionDescriptionInit as WeriftSdpInit,
} from 'werift';

function normalizeIceServers(servers: RtcIceServerConfig[]): Array<{
  urls: string;
  username?: string;
  credential?: string;
}> {
  const out: Array<{ urls: string; username?: string; credential?: string }> = [];
  for (const server of servers) {
    const urls = Array.isArray(server.urls) ? server.urls : [server.urls];
    for (const url of urls) {
      out.push({
        urls: url,
        ...(server.username ? { username: server.username } : {}),
        ...(server.credential ? { credential: server.credential } : {}),
      });
    }
  }
  return out;
}

function toNodeBuffer(data: ArrayBuffer | ArrayBufferView | string): Buffer | string {
  if (typeof data === 'string') {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return Buffer.from(data);
  }
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

function wrapDataChannel(raw: WeriftDataChannel): RtcDataChannelLike {
  let binaryType = 'arraybuffer';
  let onopenHandler: (() => void) | null = null;
  let oncloseHandler: (() => void) | null = null;
  let onerrorHandler: ((event: unknown) => void) | null = null;
  let onmessageHandler: ((event: { data: unknown }) => void) | null = null;

  raw.onopen = () => {
    onopenHandler?.();
  };
  raw.onclose = () => {
    oncloseHandler?.();
  };
  raw.onerror = (err) => {
    onerrorHandler?.(err);
  };
  raw.onmessage = (event) => {
    const payload = event.data;
    if (Buffer.isBuffer(payload)) {
      const bytes = new Uint8Array(payload.byteLength);
      bytes.set(payload);
      onmessageHandler?.({ data: bytes });
      return;
    }
    onmessageHandler?.({ data: payload });
  };

  return {
    get label() {
      return raw.label;
    },
    get readyState() {
      return raw.readyState as RtcDataChannelLike['readyState'];
    },
    get bufferedAmount() {
      return raw.bufferedAmount;
    },
    get binaryType() {
      return binaryType;
    },
    set binaryType(value: string) {
      binaryType = value;
    },
    get onopen() {
      return onopenHandler;
    },
    set onopen(fn: (() => void) | null) {
      onopenHandler = fn;
    },
    get onclose() {
      return oncloseHandler;
    },
    set onclose(fn: (() => void) | null) {
      oncloseHandler = fn;
    },
    get onerror() {
      return onerrorHandler;
    },
    set onerror(fn: ((event: unknown) => void) | null) {
      onerrorHandler = fn;
    },
    get onmessage() {
      return onmessageHandler;
    },
    set onmessage(fn: ((event: { data: unknown }) => void) | null) {
      onmessageHandler = fn;
    },
    send(data: ArrayBuffer | ArrayBufferView | string) {
      raw.send(toNodeBuffer(data));
    },
    close() {
      raw.close();
    },
  };
}

/**
 * Creates a pure-TypeScript Node.js WebRTC peer connection factory backed by `werift`,
 * implementing `@molecular/shims`'s `RtcPeerConnectionFactory` contract.
 * Isolated in this module so a native implementation (e.g. `node-datachannel`) can
 * be swapped in later without changing daemon or file-transfer code.
 */
export function createWeriftPeerConnectionFactory(): RtcPeerConnectionFactory {
  return (config): RtcPeerConnectionLike => {
    const pc = new WeriftPeerConnection({
      iceServers: normalizeIceServers(config.iceServers),
    });

    let onicecandidateHandler: RtcPeerConnectionLike['onicecandidate'] = null;
    let ondatachannelHandler: RtcPeerConnectionLike['ondatachannel'] = null;
    let onconnectionstatechangeHandler: RtcPeerConnectionLike['onconnectionstatechange'] = null;
    let oniceconnectionstatechangeHandler: RtcPeerConnectionLike['oniceconnectionstatechange'] = null;

    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        onicecandidateHandler?.({ candidate: null });
        return;
      }
      const c = event.candidate;
      onicecandidateHandler?.({
        candidate: {
          candidate: c.candidate,
          sdpMid: c.sdpMid ?? null,
          sdpMLineIndex: c.sdpMLineIndex ?? null,
          usernameFragment: c.usernameFragment ?? null,
        },
      });
    };

    pc.ondatachannel = (event) => {
      ondatachannelHandler?.({ channel: wrapDataChannel(event.channel) });
    };

    pc.connectionStateChange.subscribe(() => {
      onconnectionstatechangeHandler?.();
    });

    pc.iceConnectionStateChange.subscribe(() => {
      oniceconnectionstatechangeHandler?.();
    });

    return {
      get signalingState() {
        return pc.signalingState;
      },
      get connectionState() {
        return pc.connectionState;
      },
      get iceConnectionState() {
        return pc.iceConnectionState;
      },
      get remoteDescription(): RtcSessionDescriptionInitLike | null {
        if (!pc.remoteDescription) {
          return null;
        }
        return {
          type: pc.remoteDescription.type as RtcSessionDescriptionInitLike['type'],
          sdp: pc.remoteDescription.sdp,
        };
      },
      get onicecandidate() {
        return onicecandidateHandler;
      },
      set onicecandidate(fn) {
        onicecandidateHandler = fn;
      },
      get ondatachannel() {
        return ondatachannelHandler;
      },
      set ondatachannel(fn) {
        ondatachannelHandler = fn;
      },
      get onconnectionstatechange() {
        return onconnectionstatechangeHandler;
      },
      set onconnectionstatechange(fn) {
        onconnectionstatechangeHandler = fn;
      },
      get oniceconnectionstatechange() {
        return oniceconnectionstatechangeHandler;
      },
      set oniceconnectionstatechange(fn) {
        oniceconnectionstatechangeHandler = fn;
      },
      createDataChannel(label: string, options?: { ordered?: boolean }): RtcDataChannelLike {
        const dc = pc.createDataChannel(label, {
          ordered: options?.ordered ?? true,
        });
        return wrapDataChannel(dc);
      },
      async createOffer(): Promise<RtcSessionDescriptionInitLike> {
        const offer = await pc.createOffer();
        return {
          type: offer.type as RtcSessionDescriptionInitLike['type'],
          sdp: offer.sdp,
        };
      },
      async createAnswer(): Promise<RtcSessionDescriptionInitLike> {
        const answer = await pc.createAnswer();
        return {
          type: answer.type as RtcSessionDescriptionInitLike['type'],
          sdp: answer.sdp,
        };
      },
      async setLocalDescription(description: RtcSessionDescriptionInitLike): Promise<void> {
        if (description.type !== 'offer' && description.type !== 'answer') {
          throw new Error(`Unsupported local SDP description type: ${description.type}`);
        }
        await pc.setLocalDescription({
          type: description.type,
          sdp: description.sdp ?? '',
        });
      },
      async setRemoteDescription(description: RtcSessionDescriptionInitLike): Promise<void> {
        await pc.setRemoteDescription(description as WeriftSdpInit);
      },
      async addIceCandidate(candidate: RtcIceCandidateInitLike): Promise<void> {
        if (!candidate.candidate) {
          return;
        }
        await pc.addIceCandidate({
          candidate: candidate.candidate,
          ...(candidate.sdpMid !== undefined && candidate.sdpMid !== null
            ? { sdpMid: candidate.sdpMid }
            : {}),
          ...(candidate.sdpMLineIndex !== undefined && candidate.sdpMLineIndex !== null
            ? { sdpMLineIndex: candidate.sdpMLineIndex }
            : {}),
        });
      },
      close() {
        void pc.close().catch(() => {});
      },
    };
  };
}
