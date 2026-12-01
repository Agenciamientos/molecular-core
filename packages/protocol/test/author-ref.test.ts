import { describe, expect, it } from 'vitest';

import {
  AuthorRefSchema,
  formatAuthorHandle,
  formatShortDid,
  generateEd25519KeyPair,
} from '../src/index.js';

describe('AuthorRef primitive & handle formatting', () => {
  it('validates AuthorRef and normalizes handle slugs', () => {
    const signer = generateEd25519KeyPair();
    const space = generateEd25519KeyPair();

    const parsed = AuthorRefSchema.parse({
      did: signer.did,
      spaceDid: space.did,
      handle: ' Ana-Studio ',
      displayName: 'Ana Studio',
      storefrontUrl: 'https://ana-studio.sites.molpub.online',
    });

    expect(parsed.handle).toBe('ana-studio');
    expect(formatAuthorHandle(parsed)).toBe('@ana-studio');
  });

  it('gracefully falls back from handle -> displayName -> fallbackName -> short DID -> Anonymous', () => {
    const signer = generateEd25519KeyPair();

    expect(formatAuthorHandle({ did: signer.did, displayName: 'Studio Host' })).toBe('Studio Host');
    expect(formatAuthorHandle(null, 'Guest Visitor', signer.did)).toBe('Guest Visitor');
    expect(formatAuthorHandle(null, null, signer.did)).toBe(formatShortDid(signer.did));
    expect(formatAuthorHandle(null, null, null)).toBe('Anonymous');
  });

  it('rejects unsafe storefrontUrl schemes and invalid handles', () => {
    const signer = generateEd25519KeyPair();

    expect(() =>
      AuthorRefSchema.parse({
        did: signer.did,
        storefrontUrl: 'javascript:alert(1)',
      }),
    ).toThrow();

    expect(() =>
      AuthorRefSchema.parse({
        did: signer.did,
        handle: 'bad handle!',
      }),
    ).toThrow();
  });
});
