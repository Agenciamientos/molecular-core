import os from 'node:os';

import {
  type Ed25519KeyPair,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  randomBytes,
  toBase64Url,
  type X25519KeyPair,
} from '@molecular/protocol';
import {
  encodePairingRequestCode,
  generatePairingPin,
  HttpDevicePairingShim,
  ShimHttpClient,
} from '@molecular/shims';

import {
  buildKeystoreFromPairing,
  DEFAULT_NODE_QUOTA_BYTES,
  type NodeKeystoreData,
} from './keystore.js';

export interface NodePairingSession {
  serverUrl: string;
  appBaseUrl: string;
  deviceLabel: string;
  deviceSign: Ed25519KeyPair;
  deviceX25519: X25519KeyPair;
  pairingToken: string;
  pin: string;
  pairingCode: string;
  pairingUrl: string;
}

export function createNodePairingSession(options: {
  serverUrl: string;
  appBaseUrl?: string;
  deviceLabel?: string;
}): NodePairingSession {
  const serverUrl = options.serverUrl.replace(/\/+$/, '');
  const appBaseUrl = (options.appBaseUrl ?? serverUrl).replace(/\/+$/, '');
  const deviceLabel = (options.deviceLabel?.trim() || `CLI Node (${os.hostname()})`).slice(0, 120);

  const deviceSign = generateEd25519KeyPair();
  const deviceX25519 = generateX25519KeyPair();
  const pairingToken = toBase64Url(randomBytes(32));
  const pin = generatePairingPin();
  const pairingCode = encodePairingRequestCode({
    v: 1,
    t: pairingToken,
    d: deviceSign.did,
    x: toBase64Url(deviceX25519.publicKey),
    l: deviceLabel,
    s: 'companion-node',
  });
  const pairingUrl = `${appBaseUrl}/settings/security#pair=${pairingCode}`;

  return {
    serverUrl,
    appBaseUrl,
    deviceLabel,
    deviceSign,
    deviceX25519,
    pairingToken,
    pin,
    pairingCode,
    pairingUrl,
  };
}

export interface RunNodeDevicePairingOptions {
  session: NodePairingSession;
  httpClient?: ShimHttpClient;
  pollIntervalMs?: number;
  timeoutMs?: number;
  quotaBytes?: number;
  signal?: AbortSignal;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

async function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    throw new Error('Pairing cancelled.');
  }
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('Pairing cancelled.'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Polls the Molecular helper server until the user approves the pairing request
 * in their browser (with the 6-digit PIN) or the timeout expires.
 */
export async function runNodeDevicePairing(
  options: RunNodeDevicePairingOptions,
): Promise<NodeKeystoreData> {
  const http = options.httpClient ?? new ShimHttpClient({ baseUrl: options.session.serverUrl });
  const pairingShim = new HttpDevicePairingShim({ http });
  const pollIntervalMs = Math.max(50, options.pollIntervalMs ?? 2_000);
  const timeoutMs = Math.max(500, options.timeoutMs ?? 5 * 60 * 1_000);
  const sleep = options.sleep ?? defaultSleep;
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (options.signal?.aborted) {
      throw new Error('Pairing cancelled.');
    }

    const res = await pairingShim.pollPairingBundle({
      pairingToken: options.session.pairingToken,
      pin: options.session.pin,
      targetDeviceDid: options.session.deviceSign.did,
      deviceX25519PrivateKey: options.session.deviceX25519.privateKey,
    });

    if (res.status === 'ready') {
      return buildKeystoreFromPairing({
        serverUrl: options.session.serverUrl,
        appBaseUrl: options.session.appBaseUrl,
        deviceLabel: options.session.deviceLabel,
        deviceSign: options.session.deviceSign,
        deviceX25519: options.session.deviceX25519,
        bundle: res.bundle,
        quotaBytes: options.quotaBytes ?? DEFAULT_NODE_QUOTA_BYTES,
      });
    }

    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      break;
    }
    await sleep(Math.min(pollIntervalMs, remaining), options.signal);
  }

  throw new Error('Device pairing timed out waiting for approval.');
}
