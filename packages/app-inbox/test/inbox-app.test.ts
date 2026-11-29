import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  bytesToUtf8,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  toBase64Url,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import { INBOX_APP_ID, INBOX_MESSAGE_SCHEMA_URI, InboxApp } from '../src/inbox-app.js';

describe('@molecular/app-inbox — Generic Encrypted Async Mail', () => {
  it('sends HPKE-sealed mail between Spaces, supports threads, read/archive state, and quota purge', async () => {
    const aliceSpace = generateEd25519KeyPair();
    const alicePersona = generateEd25519KeyPair();
    const aliceDropbox = generateX25519KeyPair();

    const bobSpaceKey = generateEd25519KeyPair();
    const bobSteward = generateEd25519KeyPair();
    const bobX25519 = generateX25519KeyPair();
    const bobDropbox = generateX25519KeyPair();

    const bobStore = new WillowSpaceStore({ spaceDid: bobSpaceKey.did, defaultSigner: bobSteward });
    const bobSpace = await SpaceClient.createSpace({
      store: bobStore,
      spaceKeyPair: bobSpaceKey,
      initialSteward: bobSteward,
      initialStewardX25519: bobX25519,
      dropboxKeyPair: bobDropbox,
      initialApps: [
        {
          appId: INBOX_APP_ID,
          schemaUri: INBOX_MESSAGE_SCHEMA_URI,
          visibility: ['private', 'public-dropbox'],
          allowedRoles: ['steward'],
        },
      ],
    });

    const bobInbox = new InboxApp(bobSpace);

    // 1. Alice composes an HPKE-encrypted message addressed to Bob's Space Drop-Box
    const envelope1 = await InboxApp.composeEnvelope({
      recipientSpaceDid: bobSpaceKey.did,
      recipientDropboxPubKey: bobDropbox.publicKey,
      senderDid: alicePersona.did,
      replyTo: {
        kind: 'molecular',
        spaceDid: aliceSpace.did,
        dropboxPubKey: toBase64Url(aliceDropbox.publicKey),
      },
      message: {
        subject: 'Study Group Schedule',
        body: 'Shall we meet Thursday at 6pm?',
        senderName: 'Alice',
      },
    });

    const msg1 = await bobInbox.ingestEnvelope(envelope1, '2026-11-28T20:00:00.000Z');
    expect(msg1.read).toBe(false);
    expect(msg1.senderDid).toBe(alicePersona.did);
    expect(msg1.threadId).toBe(msg1.id);

    // Verify stored payload in Willow is encrypted ciphertext (no plaintext subject/body!)
    const rawEntry = await bobStore.get(`/apps/inbox/${msg1.id}`);
    expect(rawEntry).not.toBeNull();
    expect(bytesToUtf8(rawEntry!.bytes)).not.toContain('Study Group Schedule');

    // 2. Alice sends a follow-up in the same thread
    const envelope2 = await InboxApp.composeEnvelope({
      recipientSpaceDid: bobSpaceKey.did,
      recipientDropboxPubKey: bobDropbox.publicKey,
      senderDid: alicePersona.did,
      message: {
        subject: 'Re: Study Group Schedule',
        body: 'Also bringing the reading notes.',
        threadId: msg1.threadId,
        inReplyTo: msg1.id,
      },
    });

    const msg2 = await bobInbox.ingestEnvelope(envelope2, '2026-11-28T20:05:00.000Z');
    const thread = await bobInbox.listMessages({ threadId: msg1.threadId });
    expect(thread.map((m) => m.id)).toEqual([msg2.id, msg1.id]);

    // 3. Mark read, archive msg1, and purge archived to reclaim bytes
    await bobInbox.markRead(msg1.id, true);
    expect((await bobInbox.listMessages({ unreadOnly: true })).map((m) => m.id)).toEqual([msg2.id]);

    await bobInbox.archive(msg1.id, true);
    expect((await bobInbox.listMessages()).map((m) => m.id)).toEqual([msg2.id]);

    const purged = await bobInbox.purgeArchived();
    expect(purged.deletedCount).toBe(1);
    expect(purged.reclaimedBytes).toBeGreaterThan(0);
    expect(await bobInbox.getMessage(msg1.id)).toBeNull();
  });
});
