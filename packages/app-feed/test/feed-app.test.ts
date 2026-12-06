import {
  createMemoryTransportPair,
  SpaceClient,
  WillowSpaceStore,
} from '@molecular/core';
import {
  bytesToUtf8,
  generateEd25519KeyPair,
  generateEpochKey,
  generateX25519KeyPair,
  wrapEpochKeyForRecipient,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import { FEED_POST_SCHEMA_URI, FeedApp } from '../src/feed-app.js';

describe('@molecular/app-feed — Generic Group Chat & Public Message Feed', () => {
  it('syncs an encrypted multi-member group feed between Alice and Bob with zero plaintext leakage', async () => {
    const spaceKey = generateEd25519KeyPair();
    const aliceSign = generateEd25519KeyPair();
    const aliceX25519 = generateX25519KeyPair();
    const bobSign = generateEd25519KeyPair();
    const bobX25519 = generateX25519KeyPair();
    const dropbox = generateX25519KeyPair();

    // 1. Alice creates the Space and adds Bob as a member + wraps Epoch 2 key to both
    const aliceStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: aliceSign });
    const aliceSpace = await SpaceClient.createSpace({
      store: aliceStore,
      spaceKeyPair: spaceKey,
      initialSteward: aliceSign,
      initialStewardX25519: aliceX25519,
      dropboxKeyPair: dropbox,
      initialApps: [
        {
          appId: 'feed-team',
          schemaUri: FEED_POST_SCHEMA_URI,
          visibility: ['private'],
          allowedRoles: ['steward', 'member'],
        },
      ],
    });

    await aliceSpace.appendControlEvent({
      type: 'molecular/control/member.add/v1',
      payload: {
        targetDid: bobSign.did,
        role: 'member',
        kind: 'persona',
        allowedApps: ['feed-team'],
      },
    });

    const epoch2Key = generateEpochKey();
    const wrappedForAlice = await wrapEpochKeyForRecipient(
      epoch2Key,
      aliceX25519.publicKey,
      spaceKey.did,
      2,
    );
    const wrappedForBob = await wrapEpochKeyForRecipient(
      epoch2Key,
      bobX25519.publicKey,
      spaceKey.did,
      2,
    );

    await aliceSpace.appendControlEvent({
      type: 'molecular/control/key.rotate/v1',
      payload: {
        epochId: 2,
        wrappedKeys: {
          [aliceSign.did]: JSON.stringify(wrappedForAlice),
          [bobSign.did]: JSON.stringify(wrappedForBob),
        },
      },
    });

    const aliceFeed = new FeedApp({ space: aliceSpace, appId: 'feed-team', mode: 'private' });
    const post1 = await aliceFeed.post(
      { text: 'Welcome to the study group!', authorLabel: 'Alice', tags: ['welcome'] },
      1_700_000_001_000,
    );

    // Verify encrypted ciphertext in Willow
    const rawPost = await aliceStore.get(`/apps/feed-team/${post1.id}`);
    expect(rawPost).not.toBeNull();
    expect(bytesToUtf8(rawPost!.bytes)).not.toContain('Welcome to the study group!');

    // 2. Sync to Bob's store; Bob decrypts Alice's post and replies in his own Willow subspace
    const bobStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: bobSign });
    const [t1, t2] = createMemoryTransportPair();
    await Promise.all([aliceStore.sync(t1), bobStore.sync(t2)]);

    const bobSpace = new SpaceClient({
      store: bobStore,
      actor: bobSign,
      actorX25519: bobX25519,
    });
    const bobFeed = new FeedApp({ space: bobSpace, appId: 'feed-team', mode: 'private' });

    const bobInitialPosts = await bobFeed.listPosts();
    expect(bobInitialPosts).toHaveLength(1);
    expect(bobInitialPosts[0]!.text).toBe('Welcome to the study group!');

    const post2 = await bobFeed.post(
      { text: 'Happy to be here!', authorLabel: 'Bob', replyToId: post1.id },
      1_700_000_002_000,
    );

    // 3. Sync back to Alice -> Alice sees both posts in chronological order
    const [t3, t4] = createMemoryTransportPair();
    await Promise.all([aliceStore.sync(t3), bobStore.sync(t4)]);

    const allPosts = await aliceFeed.listPosts();
    expect(allPosts.map((p) => p.text)).toEqual([
      'Welcome to the study group!',
      'Happy to be here!',
    ]);
    expect(allPosts[1]!.authorDid).toBe(bobSign.did);
    expect((await aliceFeed.listPosts({ replyToId: post1.id })).map((p) => p.id)).toEqual([
      post2.id,
    ]);
  });

  it('supports public-read announcement boards with tag filtering and physical prefix pruning', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const space = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropbox,
    });

    const board = new FeedApp({ space, appId: 'announcements', mode: 'public-read' });
    const p1 = await board.post({ text: 'Class starts Monday', tags: ['schedule'] }, 1_700_000_001_000);
    await board.post({ text: 'Syllabus PDF updated', tags: ['materials'] }, 1_700_000_002_000);

    // Public-read stores plaintext JSON so HTTP gateways can render directly
    const raw = await store.get(`/apps/announcements/${p1.id}`);
    expect(bytesToUtf8(raw!.bytes)).toContain('Class starts Monday');

    const scheduleOnly = await board.listPosts({ tag: 'schedule' });
    expect(scheduleOnly).toHaveLength(1);

    const pruned = await board.pruneFeed();
    expect(pruned.reclaimedBytes).toBeGreaterThan(0);
    expect(await board.listPosts()).toEqual([]);
  });

  it('supports optional blog titles and images on public feeds while blocking public CDN images on private feeds', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX25519 = generateX25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const space = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: stewardX25519,
      dropboxKeyPair: dropbox,
    });

    const publicFeed = new FeedApp({ space, appId: 'feed', mode: 'public-read' });
    const privateFeed = new FeedApp({ space, appId: 'feed-private', mode: 'private' });

    const article = await publicFeed.post({
      title: 'Autumn Studio Hours',
      text: 'We are open **Saturdays** starting this week.',
      images: [{ url: 'https://cdn.example/photo.webp', alt: 'Studio interior' }],
      tags: ['hours'],
    });
    expect(article.title).toBe('Autumn Studio Hours');
    expect(article.images).toHaveLength(1);
    expect(article.images[0]!.url).toBe('https://cdn.example/photo.webp');

    await expect(
      privateFeed.post({
        text: 'Private note',
        images: [{ url: 'https://cdn.example/leaked.webp' }],
      }),
    ).rejects.toThrow(/private encrypted feed/i);

    // Editing preserves id, createdAt, authorDid and records updatedAt
    const edited = await publicFeed.updatePost(
      article.id,
      {
        title: 'Winter Studio Hours',
        text: 'Updated schedule: **Tues–Sat**.',
        tags: ['hours', 'winter'],
        images: [
          { url: 'https://cdn.example/photo-2.webp', alt: 'New cover' },
          { url: 'https://cdn.example/photo.webp', alt: 'Studio interior' },
        ],
      },
      1_700_000_050_000,
    );
    expect(edited.id).toBe(article.id);
    expect(edited.createdAt).toBe(article.createdAt);
    expect(edited.authorDid).toBe(article.authorDid);
    expect(edited.title).toBe('Winter Studio Hours');
    expect(edited.text).toBe('Updated schedule: **Tues–Sat**.');
    expect(edited.tags).toEqual(['hours', 'winter']);
    expect(edited.images.map((i) => i.url)).toEqual([
      'https://cdn.example/photo-2.webp',
      'https://cdn.example/photo.webp',
    ]);
    expect(edited.updatedAt).toBe(new Date(1_700_000_050_000).toISOString());

    const reloaded = await publicFeed.getPost(article.id);
    expect(reloaded).toEqual(edited);

    await expect(
      publicFeed.updatePost('nonexistent-id', { text: 'Nope' }),
    ).rejects.toThrow(/not found/i);
  });

  it('supports custom slugs with uniqueness and reserved-word validation plus per-post engagement flags', async () => {
    const alice = generateEd25519KeyPair();
    const aliceX25519 = generateX25519KeyPair();
    const spaceKey = generateEd25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: alice });
    const space = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: alice,
      initialStewardX25519: aliceX25519,
      dropboxKeyPair: dropbox,
    });

    const publicFeed = new FeedApp({ space, mode: 'public-read' });

    const first = await publicFeed.post(
      {
        title: 'Launch Day',
        slug: 'launch-day',
        text: 'We are live!',
        likesEnabled: true,
        commentsMode: 'moderated',
        status: 'draft',
      },
      1_700_000_100_000,
    );
    expect(first.slug).toBe('launch-day');
    expect(first.likesEnabled).toBe(true);
    expect(first.commentsMode).toBe('moderated');
    expect(first.status).toBe('draft');

    const bySlug = await publicFeed.getPostBySlug('launch-day');
    expect(bySlug?.id).toBe(first.id);

    // Duplicate slug is rejected
    await expect(
      publicFeed.post({ text: 'Another post', slug: 'launch-day' }, 1_700_000_101_000),
    ).rejects.toThrow(/already in use/i);

    // Reserved slug ('tag') is rejected
    await expect(
      publicFeed.post({ text: 'Collision', slug: 'tag' }, 1_700_000_102_000),
    ).rejects.toThrow();

    // Updating same post keeping its own slug succeeds
    const updated = await publicFeed.updatePost(
      first.id,
      {
        title: 'Launch Day (Updated)',
        slug: 'launch-day',
        text: 'Still live!',
        likesEnabled: false,
      },
      1_700_000_103_000,
    );
    expect(updated.slug).toBe('launch-day');
    expect(updated.likesEnabled).toBe(false);
  });
});
