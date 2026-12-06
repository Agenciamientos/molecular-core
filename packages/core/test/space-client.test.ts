import {
  bytesToUtf8,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  sealDropBoxEnvelope,
  utf8ToBytes,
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

  it('authorizes a device_did to read/write private records and revokes it with epoch rotation', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const deviceA = generateEd25519KeyPair();
    const deviceAX25519 = generateX25519KeyPair();
    const deviceB = generateEd25519KeyPair();
    const deviceBX25519 = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const stewardClient = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });

    // Write historical private record in epoch 1
    await stewardClient.putAppJson('notes', 'epoch1-note', { body: 'Before device A' }, 'private');

    // Authorize device A (receives epoch 2 + historical epoch 1 handoff)
    const authA = await stewardClient.authorizeDevice({
      deviceDid: deviceA.did,
      deviceX25519PublicKey: deviceAX25519.publicKey,
      recipients: [{ did: steward.did, x25519PublicKey: stewardX25519.publicKey }],
    });
    expect(authA.epochId).toBe(2);
    expect(authA.state.members.get(deviceA.did)?.kind).toBe('device');

    // Device A operates on its own synced WillowSpaceStore with its own device_did (no steward private key)
    const deviceAStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: deviceA });
    const [sToA1, sToA2] = createMemoryTransportPair();
    await Promise.all([store.sync(sToA1), deviceAStore.sync(sToA2)]);

    const deviceAClient = new SpaceClient({
      store: deviceAStore,
      actor: deviceA,
      actorX25519: deviceAX25519,
      dropboxKeyPair: dropboxKey,
      preloadedEpochKeys: authA.historicalEpochKeys,
    });

    // Device A can read epoch 1 historical note and write a new epoch 2 note
    expect(await deviceAClient.getAppJson('notes', 'epoch1-note', 'private')).toEqual({
      body: 'Before device A',
    });
    await deviceAClient.putAppJson('notes', 'epoch2-note', { body: 'From device A' }, 'private');

    // Sync Device A's write back to Steward
    const [aToS1, aToS2] = createMemoryTransportPair();
    await Promise.all([deviceAStore.sync(aToS1), store.sync(aToS2)]);
    expect(await stewardClient.getAppJson('notes', 'epoch2-note', 'private')).toEqual({
      body: 'From device A',
    });

    // Authorize device B as well
    const authB = await stewardClient.authorizeDevice({
      deviceDid: deviceB.did,
      deviceX25519PublicKey: deviceBX25519.publicKey,
      recipients: [
        { did: steward.did, x25519PublicKey: stewardX25519.publicKey },
        { did: deviceA.did, x25519PublicKey: deviceAX25519.publicKey },
      ],
    });
    expect(authB.epochId).toBe(3);

    // Revoke device A -> rotates to epoch 4 excluding device A
    const revoked = await stewardClient.revokeDevice({
      targetDid: deviceA.did,
      reason: 'lost-laptop',
      remainingRecipients: [
        { did: steward.did, x25519PublicKey: stewardX25519.publicKey },
        { did: deviceB.did, x25519PublicKey: deviceBX25519.publicKey },
      ],
    });
    expect(revoked.epochId).toBe(4);
    expect(revoked.state.revokedDids.has(deviceA.did)).toBe(true);

    // Write post-revocation secret in epoch 4
    await stewardClient.putAppJson('notes', 'epoch4-note', { body: 'After revocation' }, 'private');

    // Sync epoch 4 to both Device B and revoked Device A
    const deviceBStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: deviceB });
    const [sToB1, sToB2] = createMemoryTransportPair();
    await Promise.all([store.sync(sToB1), deviceBStore.sync(sToB2)]);
    const [sToA3, sToA4] = createMemoryTransportPair();
    await Promise.all([store.sync(sToA3), deviceAStore.sync(sToA4)]);

    // Device B can decrypt epoch 4; revoked Device A must fail
    const deviceBClient = new SpaceClient({
      store: deviceBStore,
      actor: deviceB,
      actorX25519: deviceBX25519,
      preloadedEpochKeys: authB.historicalEpochKeys,
    });
    expect(await deviceBClient.getAppJson('notes', 'epoch4-note', 'private')).toEqual({
      body: 'After revocation',
    });
    await expect(deviceAClient.getAppJson('notes', 'epoch4-note', 'private')).rejects.toThrow(
      /No wrapped key/,
    );
  });

  it('listAppJson skips entries from epochs unavailable to the actor while getAppJson still throws', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const member = generateEd25519KeyPair();
    const memberX25519 = generateX25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const stewardStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: steward,
    });
    const stewardClient = await SpaceClient.createSpace({
      store: stewardStore,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropbox,
    });

    // Write pre-join record in epoch 1
    await stewardClient.putAppJson('files', 'pre-join', { name: 'old.pdf' }, 'private');

    // Add member -> rotates to epoch 2 without handing off epoch 1 key
    const added = await stewardClient.addMember({
      targetDid: member.did,
      targetX25519PublicKey: memberX25519.publicKey,
      role: 'member',
      recipients: [{ did: steward.did, x25519PublicKey: stewardX25519.publicKey }],
    });
    expect(added.epochId).toBe(2);

    // Write post-join record in epoch 2
    await stewardClient.putAppJson('files', 'post-join', { name: 'new.pdf' }, 'private');

    const memberStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: member,
    });
    const [tx1, tx2] = createMemoryTransportPair();
    await Promise.all([stewardStore.sync(tx1), memberStore.sync(tx2)]);

    // Without preloaded historical keys: listAppJson skips epoch 1 cleanly and returns epoch 2
    const memberClient = new SpaceClient({
      store: memberStore,
      actor: member,
      actorX25519: memberX25519,
    });
    const listed = await memberClient.listAppJson<{ name: string }>('files', 'private');
    expect(listed).toEqual([{ id: 'post-join', data: { name: 'new.pdf' } }]);
    await expect(memberClient.getAppJson('files', 'pre-join', 'private')).rejects.toThrow(
      /No wrapped key/,
    );

    // With preloaded historical keys exported by Steward: member decrypts both epoch 1 and 2
    const historicalKeys = await stewardClient.exportUnlockedEpochKeys();
    const memberWithHistory = new SpaceClient({
      store: memberStore,
      actor: member,
      actorX25519: memberX25519,
      preloadedEpochKeys: historicalKeys,
    });
    const listedAll = await memberWithHistory.listAppJson<{ name: string }>('files', 'private');
    expect(listedAll.map((r) => r.id).sort()).toEqual(['post-join', 'pre-join']);
  });

  it('blocks unauthorized local writes before mutating the Willow store (Stage 17e)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();
    const outsider = generateEd25519KeyPair();
    const outsiderX25519 = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });

    const outsiderClient = new SpaceClient({
      store,
      actor: outsider,
      actorX25519: outsiderX25519,
    });

    await expect(
      outsiderClient.putAppJson('storefront', 'site.json', { name: 'Spoofed' }, 'public-read'),
    ).rejects.toThrow(/UNAUTHORIZED_WRITER/);
    await expect(
      outsiderClient.putAppJson('notes', 'secret', { text: 'nope' }, 'private'),
    ).rejects.toThrow(/UNAUTHORIZED_WRITER/);
    await expect(outsiderClient.deleteAppRecord('storefront', 'site.json')).rejects.toThrow(
      /UNAUTHORIZED_WRITER/,
    );
    await expect(outsiderClient.pruneApp('storefront')).rejects.toThrow(/UNAUTHORIZED_WRITER/);
    expect(await store.get('/apps/storefront/site.json')).toBeNull();
  });

  it('isolates poison-pill JSON and corrupt ciphertext entries in listAppJson (Stage 18a)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const corruptEntries: Array<{ appId: string; recordId: string }> = [];

    const client = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });

    const resilientClient = new SpaceClient({
      store,
      actor: steward,
      actorX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
      onCorruptEntry: ({ appId, recordId }) => corruptEntries.push({ appId, recordId }),
    });

    await client.putAppJson('notes', 'good-1', { text: 'valid private note' }, 'private');
    await client.putAppJson('feed', 'good-pub', { text: 'valid public post' }, 'public-read');

    // Inject raw poison-pill entries directly via WillowSpaceStore
    await store.put('/apps/notes/bad-json', utf8ToBytes('not valid json {{{'), {
      authorDid: steward.did,
    });
    await store.put(
      '/apps/notes/bad-cipher',
      utf8ToBytes(
        JSON.stringify({
          version: 1,
          alg: 'AES-256-GCM',
          epochId: 1,
          iv: 'AAAAAAAAAAAAAAAA',
          ciphertext: 'AAAAAAAAAAAAAAAAAAAAAA',
        }),
      ),
      { authorDid: steward.did },
    );
    await store.put('/apps/feed/bad-pub', utf8ToBytes('<<<not-json>>>'), {
      authorDid: steward.did,
    });

    const privateItems = await resilientClient.listAppJson<{ text: string }>('notes', 'private');
    expect(privateItems).toEqual([{ id: 'good-1', data: { text: 'valid private note' } }]);

    const publicItems = await resilientClient.listAppJson<{ text: string }>('feed', 'public-read');
    expect(publicItems).toEqual([{ id: 'good-pub', data: { text: 'valid public post' } }]);

    expect(corruptEntries.map((e) => `${e.appId}/${e.recordId}`).sort()).toEqual([
      'feed/bad-pub',
      'notes/bad-cipher',
      'notes/bad-json',
    ]);
  });

  it('enforces space.lock locally in SpaceClient and over P2P sync in WillowSpaceStore (Stage 18c)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const member = generateEd25519KeyPair();
    const memberX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const stewardStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: steward,
      enforceControlLogAuthorization: true,
    });
    const stewardClient = await SpaceClient.createSpace({
      store: stewardStore,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });
    await stewardClient.addMember({
      targetDid: member.did,
      targetX25519PublicKey: memberX25519.publicKey,
      role: 'member',
      recipients: [{ did: steward.did, x25519PublicKey: stewardX25519.publicKey }],
    });

    // Freeze Space to steward-only
    const locked = await stewardClient.lockSpace({
      mode: 'steward-only',
      reason: 'Emergency freeze',
    });
    expect(locked.lock.mode).toBe('steward-only');

    // Member syncs locked state
    const memberStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: member,
      enforceControlLogAuthorization: true,
    });
    await memberStore.importArchive(await stewardStore.exportArchive(), 'remote');

    const memberClient = new SpaceClient({
      store: memberStore,
      actor: member,
      actorX25519: memberX25519,
    });

    // Local write by member is rejected
    await expect(
      memberClient.putAppJson('feed', 'p1', { text: 'blocked' }, 'public-read'),
    ).rejects.toThrow(/SPACE_LOCKED/);

    // Raw Willow write by member attempting to push over P2P to stewardStore is also rejected
    await memberStore.put('/apps/feed/p1', utf8ToBytes('{"text":"bypass"}'), {
      authorDid: member.did,
    });
    await expect(
      stewardStore.importArchive(await memberStore.exportArchive(), 'remote'),
    ).rejects.toThrow(/SPACE_LOCKED/);

    // Steward can still write in steward-only mode
    await stewardClient.putAppJson('feed', 'steward-notice', { text: 'Space frozen' }, 'public-read');
    expect(await stewardClient.getAppJson('feed', 'steward-notice', 'public-read')).toEqual({
      text: 'Space frozen',
    });

    // Unlock restores member writes
    const unlocked = await stewardClient.unlockSpace();
    expect(unlocked.lock.mode).toBe('unlocked');
  });

  it('prevents non-steward members from modifying another member’s /by/<authorDid>/* path locally and over P2P (Stage 18b)', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const alice = generateEd25519KeyPair();
    const aliceX25519 = generateX25519KeyPair();
    const bob = generateEd25519KeyPair();
    const bobX25519 = generateX25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const stewardStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: steward,
      enforceControlLogAuthorization: true,
    });
    const stewardClient = await SpaceClient.createSpace({
      store: stewardStore,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });
    await stewardClient.addMembersBatch({
      members: [
        { targetDid: alice.did, targetX25519PublicKey: aliceX25519.publicKey, role: 'member' },
        { targetDid: bob.did, targetX25519PublicKey: bobX25519.publicKey, role: 'member' },
      ],
      recipients: [{ did: steward.did, x25519PublicKey: stewardX25519.publicKey }],
    });

    const aliceStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: alice,
      enforceControlLogAuthorization: true,
    });
    await aliceStore.importArchive(await stewardStore.exportArchive(), 'remote');
    const aliceClient = new SpaceClient({
      store: aliceStore,
      actor: alice,
      actorX25519: aliceX25519,
    });
    await aliceClient.putAppJson('group-feed', `by/${alice.did}/post-1`, { text: 'Alice post' }, 'private');
    await stewardStore.importArchive(await aliceStore.exportArchive(), 'remote');

    const bobStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: bob,
      enforceControlLogAuthorization: true,
    });
    await bobStore.importArchive(await stewardStore.exportArchive(), 'remote');
    const bobClient = new SpaceClient({
      store: bobStore,
      actor: bob,
      actorX25519: bobX25519,
    });

    // Bob cannot overwrite or delete Alice's author-scoped post locally
    await expect(
      bobClient.putAppJson('group-feed', `by/${alice.did}/post-1`, { text: 'Defaced' }, 'private'),
    ).rejects.toThrow(/UNAUTHORIZED_WRITER/);
    await expect(bobClient.deleteAppRecord('group-feed', `by/${alice.did}/post-1`)).rejects.toThrow(
      /UNAUTHORIZED_WRITER/,
    );

    // Raw Willow write by Bob attempting to overwrite Alice's path over P2P is rejected by stewardStore
    await bobStore.put(`/apps/group-feed/by/${alice.did}/post-1`, utf8ToBytes('{"bad":true}'), {
      authorDid: bob.did,
    });
    await expect(
      stewardStore.importArchive(await bobStore.exportArchive(), 'remote'),
    ).rejects.toThrow(/UNAUTHORIZED_WRITER/);

    // Steward CAN moderate/delete Alice's author-scoped post
    await stewardClient.deleteAppRecord('group-feed', `by/${alice.did}/post-1`);
    expect(await stewardStore.get(`/apps/group-feed/by/${alice.did}/post-1`)).toBeNull();
  });
});
