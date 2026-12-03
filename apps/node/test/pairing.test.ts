import {
  generateEd25519KeyPair,
  generateEpochKey,
  generateX25519KeyPair,
  randomBytes,
  renderTerminalQr,
  toBase64Url,
} from '@molecular/protocol';
import {
  HttpDevicePairingShim,
  parsePairingRequestCode,
  ShimHttpClient,
} from '@molecular/shims';
import { describe, expect, it } from 'vitest';

import { createNodePairingSession, runNodeDevicePairing } from '../src/pairing.js';

describe('Node Device Pairing', () => {
  it('generates a clickable #pair= URL and completes end-to-end HPKE+PIN pairing', async () => {
    const session = createNodePairingSession({
      serverUrl: 'https://app.molpub.online',
      deviceLabel: 'Linux Workstation',
    });

    expect(session.pin).toMatch(/^\d{6}$/);
    expect(session.pairingUrl).toBe(
      `https://app.molpub.online/settings/security#pair=${session.pairingCode}`,
    );

    const terminalQr = renderTerminalQr(session.pairingUrl);
    expect(terminalQr).toContain('█');
    expect(terminalQr.split('\n').length).toBeGreaterThan(20);

    const parsedReq = parsePairingRequestCode(session.pairingUrl);
    expect(parsedReq.d).toBe(session.deviceSign.did);
    expect(parsedReq.l).toBe('Linux Workstation');

    // Simulate the helper server's transient pairing store in memory
    let storedEnvelope: unknown = null;
    let pollCount = 0;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (init?.method === 'POST' && url.endsWith('/api/v1/device-pairing')) {
        const body = JSON.parse(String(init.body)) as { encryptedBundle: unknown };
        storedEnvelope = body.encryptedBundle;
        return new Response(
          JSON.stringify({ ok: true, expiresAt: new Date(Date.now() + 60_000).toISOString() }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes(`/api/v1/device-pairing/${encodeURIComponent(session.pairingToken)}`)) {
        pollCount += 1;
        if (!storedEnvelope) {
          return new Response(JSON.stringify({ status: 'pending' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(
          JSON.stringify({
            status: 'ready',
            encryptedBundle: storedEnvelope,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('Not found', { status: 404 });
    };

    const httpClient = new ShimHttpClient({
      baseUrl: 'https://app.molpub.online',
      fetchImpl: mockFetch,
    });
    httpClient.setToken('approver-bearer-token');

    const spaceKey = generateEd25519KeyPair();
    const stewardKey = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const billingKey = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();
    const epoch1 = generateEpochKey();

    const approverShim = new HttpDevicePairingShim({ http: httpClient });

    const pairingPromise = runNodeDevicePairing({
      session,
      httpClient,
      pollIntervalMs: 50,
      timeoutMs: 5_000,
      sleep: async () => {
        // On first pending poll, simulate the user clicking Approve in the browser
        if (!storedEnvelope) {
          await approverShim.publishPairingBundle({
            request: parsedReq,
            pin: session.pin,
            senderDid: stewardKey.did,
            bundle: {
              mode: 'sovereign-local',
              spaceDid: spaceKey.did,
              stewardDid: stewardKey.did,
              stewardX25519PubKey: toBase64Url(stewardX25519.publicKey),
              subdomain: 'my-habitat',
              billingAuthPrivateKey: toBase64Url(billingKey.privateKey),
              rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
              dropboxPrivateKey: toBase64Url(dropboxKey.privateKey),
              historicalEpochKeys: { '1': toBase64Url(epoch1) },
              createdAt: new Date().toISOString(),
            },
          });
        }
      },
    });

    const ksData = await pairingPromise;
    expect(pollCount).toBeGreaterThanOrEqual(2);
    expect(ksData.spaceDid).toBe(spaceKey.did);
    expect(ksData.deviceSign.did).toBe(session.deviceSign.did);
    expect(ksData.billingAuthKey.did).toBe(billingKey.did);
    expect(ksData.subdomain).toBe('my-habitat');
  });
});
