import { createRootMnemonic, generateEd25519KeyPair } from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  MemorySeedStorage,
  solvePowChallenge,
  SovereignIdentityShim,
  unwrapMnemonicWithPin,
  verifyPowChallenge,
  wrapMnemonicWithPin,
} from '../src/index.js';

describe('@molecular/shims primitives', () => {
  it('wraps and unwraps a BIP-39 mnemonic with a client-side PIN via WebCrypto PBKDF2 + AES-GCM', async () => {
    const mnemonic = createRootMnemonic();
    const vault = await wrapMnemonicWithPin(mnemonic, 'my-secret-pin', 100_000);

    expect(vault.kdf).toBe('PBKDF2-SHA256');
    expect(vault.ciphertext).not.toContain(mnemonic.split(' ')[0]!);

    const recovered = await unwrapMnemonicWithPin(vault, 'my-secret-pin');
    expect(recovered).toBe(mnemonic);

    await expect(unwrapMnemonicWithPin(vault, 'wrong-pin')).rejects.toThrow();
    await expect(wrapMnemonicWithPin(mnemonic, '123')).rejects.toThrow();
  });

  it('solves and verifies space-bound SHA-256 Proof-of-Work bot challenges', async () => {
    const spaceA = generateEd25519KeyPair();
    const spaceB = generateEd25519KeyPair();

    const solution = await solvePowChallenge({
      spaceDid: spaceA.did,
      challenge: 'challenge-token-1234',
      difficulty: 10,
    });

    expect(
      await verifyPowChallenge({
        spaceDid: spaceA.did,
        solution,
        minDifficulty: 10,
      }),
    ).toBe(true);

    // Bound to target spaceDid
    expect(
      await verifyPowChallenge({
        spaceDid: spaceB.did,
        solution,
        minDifficulty: 10,
      }),
    ).toBe(false);

    // Rejects expired timestamp
    expect(
      await verifyPowChallenge({
        spaceDid: spaceA.did,
        solution,
        minDifficulty: 10,
        nowMs: solution.timestamp + 10 * 60 * 1000,
      }),
    ).toBe(false);
  });

  it('manages local sovereign identity unlock, mnemonic export, deterministic restore, and lock', async () => {
    const storage = new MemorySeedStorage();
    const shim = new SovereignIdentityShim({ storage });

    expect(await shim.isAuthenticated()).toBe(false);
    const unlocked1 = await shim.unlock();
    expect(await shim.isAuthenticated()).toBe(true);

    const exported = await shim.exportMnemonic();
    const manifestKey1 = await unlocked1.getRootManifestKey();

    await shim.lock();
    expect(await shim.isAuthenticated()).toBe(false);

    // Fresh shim restoring from exported mnemonic derives identical keys
    const restoredShim = new SovereignIdentityShim();
    const unlocked2 = await restoredShim.unlock({ mnemonic: exported });
    expect(unlocked2.deviceDid).toBe(unlocked1.deviceDid);
    expect(await unlocked2.getRootManifestKey()).toEqual(manifestKey1);
  });
});
