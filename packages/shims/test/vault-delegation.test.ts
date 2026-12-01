import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  isPathCoveredByCapabilities,
  issueCapabilityToken,
  toBase64Url,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  buildVaultAuthorizeUrl,
  encodeVaultErrorFragment,
  encodeVaultGrantFragment,
  extractAppIdsFromCaps,
  parseVaultAuthorizeParams,
  parseVaultGrantFragment,
} from '../src/index.js';

describe('Stage 7 — External App UCAN Delegation SDK', () => {
  it('round-trips Vault /authorize URL params and #fragment grant', () => {
    const appSign = generateEd25519KeyPair();
    const appX25519 = generateX25519KeyPair();
    const steward = generateEd25519KeyPair();
    const space = generateEd25519KeyPair();

    const caps = [
      { with: 'app:tasks', can: 'app/read' as const },
      { with: 'app:tasks', can: 'app/write' as const },
    ];

    const url = buildVaultAuthorizeUrl('https://app.molpub.online', {
      appName: 'Shared Tasks',
      appOrigin: 'https://tasks.molpub.online',
      appDid: appSign.did,
      appX25519Pub: toBase64Url(appX25519.publicKey),
      requestedCaps: caps,
      redirectUri: 'https://tasks.molpub.online/callback',
      state: 'csrf-state-123456',
    });

    const parsed = parseVaultAuthorizeParams(new URL(url).searchParams);
    expect(parsed.appName).toBe('Shared Tasks');
    expect(parsed.appOrigin).toBe('https://tasks.molpub.online');
    expect(parsed.appDid).toBe(appSign.did);
    expect(parsed.requestedCaps).toEqual(caps);
    expect(extractAppIdsFromCaps(parsed.requestedCaps)).toEqual(['tasks']);

    const capability = issueCapabilityToken({
      issuer: steward,
      audienceDid: appSign.did,
      spaceDid: space.did,
      caps,
      exp: Date.now() + 60_000,
    });

    const fragment = encodeVaultGrantFragment({
      version: 1,
      spaceDid: space.did,
      spaceLabel: 'My Homestead',
      serverBaseUrl: 'https://app.molpub.online',
      capability,
      epochId: 2,
      state: parsed.state,
    });

    const decoded = parseVaultGrantFragment(`#${fragment}`);
    expect(decoded?.ok).toBe(true);
    if (decoded?.ok) {
      expect(decoded.grant.spaceDid).toBe(space.did);
      expect(decoded.grant.capability.aud).toBe(appSign.did);
      expect(decoded.grant.epochId).toBe(2);
    }

    const errFrag = encodeVaultErrorFragment('access_denied', 'csrf-state-123456');
    const decodedErr = parseVaultGrantFragment(`#${errFrag}`);
    expect(decodedErr).toEqual({
      ok: false,
      error: 'access_denied',
      state: 'csrf-state-123456',
    });
  });

  it('rejects mismatched redirectUri origins and non-app governance scopes', () => {
    const appSign = generateEd25519KeyPair();
    const appX25519 = generateX25519KeyPair();

    expect(() =>
      buildVaultAuthorizeUrl('https://app.molpub.online', {
        appName: 'Evil App',
        appOrigin: 'https://tasks.molpub.online',
        appDid: appSign.did,
        appX25519Pub: toBase64Url(appX25519.publicKey),
        requestedCaps: [{ with: 'app:tasks', can: 'app/read' }],
        redirectUri: 'https://evil.example.com/steal',
        state: 'state-12345678',
      }),
    ).toThrow(/redirectUri must match appOrigin/);

    expect(() =>
      buildVaultAuthorizeUrl('https://app.molpub.online', {
        appName: 'Greedy App',
        appOrigin: 'https://tasks.molpub.online',
        appDid: appSign.did,
        appX25519Pub: toBase64Url(appX25519.publicKey),
        requestedCaps: [{ with: 'space', can: 'space/govern' }],
        redirectUri: 'https://tasks.molpub.online/cb',
        state: 'state-12345678',
      }),
    ).toThrow();
  });

  it('enforces path-level UCAN capability coverage accurately', () => {
    const tasksCaps = [
      { with: 'app:tasks', can: 'app/read' as const },
      { with: 'app:tasks', can: 'app/write' as const },
    ];
    expect(isPathCoveredByCapabilities('/apps/tasks/item-1', tasksCaps, 'app/write')).toBe(true);
    expect(isPathCoveredByCapabilities('/apps/inbox/msg-1', tasksCaps, 'app/write')).toBe(false);
    expect(isPathCoveredByCapabilities('/_meta/control/0002', tasksCaps, 'app/write')).toBe(false);

    const readOnlyCaps = [{ with: 'app:tasks', can: 'app/read' as const }];
    expect(isPathCoveredByCapabilities('/apps/tasks/item-1', readOnlyCaps, 'app/read')).toBe(true);
    expect(isPathCoveredByCapabilities('/apps/tasks/item-1', readOnlyCaps, 'app/write')).toBe(false);

    const pathScopedCaps = [{ with: 'app:homework/student-1/*', can: 'app/write' as const }];
    expect(
      isPathCoveredByCapabilities('/apps/homework/student-1/lab1.json', pathScopedCaps, 'app/write'),
    ).toBe(true);
    expect(
      isPathCoveredByCapabilities('/apps/homework/student-2/lab1.json', pathScopedCaps, 'app/write'),
    ).toBe(false);
  });
});
