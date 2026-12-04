import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  bytesToUtf8,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  toBase64Url,
} from '@molecular/protocol';
import { describe, expect, it } from 'vitest';

import {
  createInboxThreadId,
  INBOX_APP_ID,
  INBOX_MESSAGE_SCHEMA_URI,
  InboxApp,
  InboxMessageRecordSchema,
} from '../src/inbox-app.js';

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

  it('stores local sent messages, groups them in threads, and filters by direction', async () => {
    const aliceSpaceKey = generateEd25519KeyPair();
    const aliceSteward = generateEd25519KeyPair();
    const aliceX25519 = generateX25519KeyPair();
    const aliceDropbox = generateX25519KeyPair();

    const bobSpaceKey = generateEd25519KeyPair();
    const bobDropbox = generateX25519KeyPair();

    const aliceStore = new WillowSpaceStore({
      spaceDid: aliceSpaceKey.did,
      defaultSigner: aliceSteward,
    });
    const aliceSpace = await SpaceClient.createSpace({
      store: aliceStore,
      spaceKeyPair: aliceSpaceKey,
      initialSteward: aliceSteward,
      initialStewardX25519: aliceX25519,
      dropboxKeyPair: aliceDropbox,
      initialApps: [
        {
          appId: INBOX_APP_ID,
          schemaUri: INBOX_MESSAGE_SCHEMA_URI,
          visibility: ['private', 'public-dropbox'],
          allowedRoles: ['steward'],
        },
      ],
    });

    const aliceInbox = new InboxApp(aliceSpace);
    const sharedThreadId = createInboxThreadId();

    const sent = await aliceInbox.recordSentMessage({
      recipientSpaceDid: bobSpaceKey.did,
      recipientDropboxPubKey: toBase64Url(bobDropbox.publicKey),
      recipientName: '@bob',
      senderDid: aliceSteward.did,
      sentAt: '2026-11-29T10:00:00.000Z',
      message: {
        subject: 'Hello Bob',
        body: 'Are we still on for Friday?',
        threadId: sharedThreadId,
        senderName: 'Alice',
      },
    });

    expect(sent.direction).toBe('outbound');
    expect(sent.read).toBe(true);
    expect(sent.threadId).toBe(sharedThreadId);
    expect(sent.recipientSpaceDid).toBe(bobSpaceKey.did);
    expect(sent.recipientName).toBe('@bob');
    expect(sent.replyTo).toEqual({
      kind: 'molecular',
      spaceDid: bobSpaceKey.did,
      dropboxPubKey: toBase64Url(bobDropbox.publicKey),
    });

    // Bob replies to Alice on the same threadId
    const replyEnvelope = await InboxApp.composeEnvelope({
      recipientSpaceDid: aliceSpaceKey.did,
      recipientDropboxPubKey: aliceDropbox.publicKey,
      senderDid: bobSpaceKey.did,
      replyTo: {
        kind: 'molecular',
        spaceDid: bobSpaceKey.did,
        dropboxPubKey: toBase64Url(bobDropbox.publicKey),
      },
      message: {
        subject: 'Re: Hello Bob',
        body: 'Yes, see you at 5pm.',
        threadId: sharedThreadId,
        inReplyTo: sent.id,
        senderName: 'Bob',
      },
    });
    const received = await aliceInbox.ingestEnvelope(replyEnvelope, '2026-11-29T10:05:00.000Z');
    expect(received.direction).toBe('inbound');
    expect(received.read).toBe(false);

    const inboundOnly = await aliceInbox.listMessages({ direction: 'inbound' });
    expect(inboundOnly.map((m) => m.id)).toEqual([received.id]);

    const outboundOnly = await aliceInbox.listMessages({ direction: 'outbound' });
    expect(outboundOnly.map((m) => m.id)).toEqual([sent.id]);

    const thread = await aliceInbox.listMessages({ threadId: sharedThreadId });
    expect(thread.map((m) => m.id)).toEqual([received.id, sent.id]);

    // Legacy record without direction/pinned defaults cleanly
    const legacy = InboxMessageRecordSchema.parse({
      id: 'mail-legacy-1',
      threadId: 'mail-legacy-1',
      senderDid: null,
      subject: 'Legacy Subject',
      body: 'Legacy Body',
      read: true,
      archived: false,
      receivedAt: '2026-11-01T00:00:00.000Z',
    });
    expect(legacy.direction).toBe('inbound');
    expect(legacy.pinned).toBe(false);
  });

  it('supports sender approval/blocking, pinning protection, and archived retention policy', async () => {
    const spaceKey = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const x25519 = generateX25519KeyPair();
    const dropbox = generateX25519KeyPair();
    const sender = generateEd25519KeyPair();

    const store = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const space = await SpaceClient.createSpace({
      store,
      spaceKeyPair: spaceKey,
      initialSteward: steward,
      initialStewardX25519: x25519,
      dropboxKeyPair: dropbox,
      initialApps: [
        {
          appId: INBOX_APP_ID,
          schemaUri: INBOX_MESSAGE_SCHEMA_URI,
          visibility: ['private', 'public-dropbox'],
          allowedRoles: ['steward'],
        },
      ],
    });

    const inbox = new InboxApp(space);

    // Default settings
    expect(await inbox.getSettings()).toEqual({
      approvedSenders: [],
      blockedSenders: [],
      autoPurgeArchivedDays: null,
    });

    // Approve -> Block -> Unblock transitions
    await inbox.approveSender(sender.did);
    expect((await inbox.getSettings()).approvedSenders).toEqual([sender.did]);
    expect(await inbox.isSenderBlocked(sender.did)).toBe(false);

    await inbox.blockSender(sender.did);
    expect((await inbox.getSettings()).blockedSenders).toEqual([sender.did]);
    expect((await inbox.getSettings()).approvedSenders).toEqual([]);
    expect(await inbox.isSenderBlocked(sender.did)).toBe(true);

    await inbox.unblockSender(sender.did);
    expect(await inbox.isSenderBlocked(sender.did)).toBe(false);

    // Settings record is never returned by listMessages
    expect(await inbox.listMessages({ includeArchived: true })).toEqual([]);

    // Pinned archived message is protected from both retention policy and purgeArchived
    const oldEnv = await InboxApp.composeEnvelope({
      recipientSpaceDid: spaceKey.did,
      recipientDropboxPubKey: dropbox.publicKey,
      senderDid: sender.did,
      message: { subject: 'Old Unpinned', body: 'Should expire' },
    });
    const pinnedEnv = await InboxApp.composeEnvelope({
      recipientSpaceDid: spaceKey.did,
      recipientDropboxPubKey: dropbox.publicKey,
      senderDid: sender.did,
      message: { subject: 'Old Pinned', body: 'Keep forever' },
    });
    const recentEnv = await InboxApp.composeEnvelope({
      recipientSpaceDid: spaceKey.did,
      recipientDropboxPubKey: dropbox.publicKey,
      senderDid: sender.did,
      message: { subject: 'Recent Archived', body: 'Within 30 days' },
    });

    const oldMsg = await inbox.ingestEnvelope(oldEnv, '2026-01-01T00:00:00.000Z');
    const pinnedMsg = await inbox.ingestEnvelope(pinnedEnv, '2026-01-01T00:00:00.000Z');
    const recentMsg = await inbox.ingestEnvelope(recentEnv, '2026-06-20T00:00:00.000Z');

    await inbox.archive(oldMsg.id, true);
    await inbox.archive(pinnedMsg.id, true);
    await inbox.pinMessage(pinnedMsg.id, true);
    await inbox.archive(recentMsg.id, true);

    await inbox.updateSettings({ autoPurgeArchivedDays: 30 });
    const retention = await inbox.applyRetentionPolicy(Date.parse('2026-07-01T00:00:00.000Z'));
    expect(retention.deletedCount).toBe(1);
    expect(await inbox.getMessage(oldMsg.id)).toBeNull();
    expect(await inbox.getMessage(pinnedMsg.id)).not.toBeNull();
    expect(await inbox.getMessage(recentMsg.id)).not.toBeNull();

    // Manual purgeArchived deletes recentMsg, still protects pinnedMsg
    const purged = await inbox.purgeArchived();
    expect(purged.deletedCount).toBe(1);
    expect(await inbox.getMessage(recentMsg.id)).toBeNull();
    expect(await inbox.getMessage(pinnedMsg.id)).not.toBeNull();
  });
});
