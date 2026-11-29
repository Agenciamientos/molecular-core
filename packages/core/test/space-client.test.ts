import {
  bytesToUtf8,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  sealDropBoxEnvelope,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import { SpaceClient } from '../src/space/space-client.js';
import { createMemoryTransportPair, WillowSpaceStore } from '../src/willow/willow-space-store.js';

describe('SpaceClient (app-neutral substrate)', () => {
  it('initializes a Space, encrypts private app data, opens HPKE Drop-Box envelopes, and recovers from a blind seeder', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const client = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
      initialApps: [
        {
          appId: 'notes',
          schemaUri: 'https://molecular.spec/apps/notes/v1',
          visibility: ['private'],
          allowedRoles: ['steward'],
        },
      ],
    });

    const state = await client.loadState();
    expect(state.spaceDid).toBe(spaceKey.did);
    expect(state.currentEpochId).toBe(1);
    expect(state.apps.has('notes')).toBe(true);

    // Private write must store ciphertext only
    await client.putAppJson('notes', 'secret-1', { title: 'Top Secret Plan' }, 'private');
    const raw = await store.get('/apps/notes/secret-1');
    expect(raw).not.toBeNull();
    expect(bytesToUtf8(raw!.bytes)).not.toContain('Top Secret Plan');
    expect(bytesToUtf8(raw!.bytes)).toContain('AES-256-GCM');

    // Public-read write stores plaintext JSON
    await client.putAppJson('profile', 'info', { displayName: 'Homestead' }, 'public-read');
    const rawPublic = await store.get('/apps/profile/info');
    expect(bytesToUtf8(rawPublic!.bytes)).toContain('Homestead');

    // Generic HPKE Drop-Box decryption
    const envelope = await sealDropBoxEnvelope({
      spaceDid: spaceKey.did,
      recipientX25519PublicKey: dropboxKey.publicKey,
      payload: {
        appId: 'inbox',
        schema: 'https://molecular.spec/apps/inbox/message/v1',
        senderDid: null,
        body: { text: 'Hello Space' },
      },
    });
    const decryptedDrop = await client.openDropBox(envelope);
    expect(decryptedDrop.appId).toBe('inbox');
    expect(decryptedDrop.body).toEqual({ text: 'Hello Space' });

    // Sync to blind seeder -> recover on fresh device
    const blindSeeder = new WillowSpaceStore({ spaceDid: spaceKey.did });
    const [t1, t2] = createMemoryTransportPair();
    await Promise.all([store.sync(t1), blindSeeder.sync(t2)]);

    const freshStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const [t3, t4] = createMemoryTransportPair();
    await Promise.all([freshStore.sync(t3), blindSeeder.sync(t4)]);

    const recovered = new SpaceClient({
      store: freshStore,
      actor: steward,
      actorX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });
    const recoveredNote = await recovered.getAppJson<{ title: string }>('notes', 'secret-1', 'private');
    expect(recoveredNote).toEqual({ title: 'Top Secret Plan' });
  });
});
