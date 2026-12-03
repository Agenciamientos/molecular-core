import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { DEFAULT_DOCS_APP_ID, DOC_RECORD_SCHEMA_URI, DocsApp } from '@molecular/app-docs';
import {
  computeSha256Hex,
  DEFAULT_FILES_APP_ID,
  FILE_RECORD_SCHEMA_URI,
  FilesApp,
  MemoryFileStorage,
  type P2pFileTransport,
  SpaceFileTransferEngine,
} from '@molecular/app-files';
import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  buildGroupMemberCapabilities,
  type EphemeralChannel,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  issueCapabilityToken,
  randomBytes,
  type SyncTransport,
  toBase64Url,
} from '@molecular/protocol';
import {
  encodePublicGroupInviteUrl,
  encodeSpaceMemberInvite,
  parseMemberIdentityCard,
  publishGroupJoinApproval,
  publishOneClickSpaceInvite,
  ShimHttpClient,
} from '@molecular/shims';
import { afterEach, describe, expect, it } from 'vitest';

import { runNodeCli } from '../src/cli.js';
import { createDefaultNodeConfig } from '../src/config.js';
import { MolecularNodeDaemon } from '../src/daemon.js';
import {
  getGroupsKeystorePath,
  joinGroupFromInviteInput,
  loadJoinedGroups,
  removeJoinedGroup,
  saveJoinedGroup,
} from '../src/groups-store.js';
import { buildKeystoreFromPairing, decodeNodeKeystore, saveNodeKeystore } from '../src/keystore.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-groups-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function createPairedSyncTransports(): [SyncTransport, SyncTransport] {
  const listenersA = new Set<(frame: Uint8Array) => void>();
  const listenersB = new Set<(frame: Uint8Array) => void>();

  const transportA: SyncTransport = {
    id: 'mock-sync-a',
    kind: 'ws-relay',
    send: async (frame) => {
      for (const fn of listenersB) fn(frame.slice());
    },
    onFrame: (listener) => {
      listenersA.add(listener);
      return () => listenersA.delete(listener);
    },
    close: async () => {
      listenersA.clear();
    },
  };

  const transportB: SyncTransport = {
    id: 'mock-sync-b',
    kind: 'ws-relay',
    send: async (frame) => {
      for (const fn of listenersA) fn(frame.slice());
    },
    onFrame: (listener) => {
      listenersB.add(listener);
      return () => listenersB.delete(listener);
    },
    close: async () => {
      listenersB.clear();
    },
  };

  return [transportA, transportB];
}

class MockEphemeralHub {
  private readonly peers = new Map<string, Map<string, Set<(bytes: Uint8Array) => void>>>();

  public createChannel(peerId: string): EphemeralChannel {
    const topicMap = new Map<string, Set<(bytes: Uint8Array) => void>>();
    this.peers.set(peerId, topicMap);

    return {
      publish: async (topic: string, bytes: Uint8Array) => {
        for (const [otherId, map] of this.peers.entries()) {
          if (otherId === peerId) continue;
          const set = map.get(topic);
          if (!set) continue;
          for (const listener of [...set]) {
            listener(bytes.slice());
          }
        }
      },
      subscribe: (topic: string, listener: (bytes: Uint8Array) => void) => {
        let set = topicMap.get(topic);
        if (!set) {
          set = new Set();
          topicMap.set(topic, set);
        }
        set.add(listener);
        return () => set!.delete(listener);
      },
    };
  }
}

class MockP2pMesh {
  private readonly peers = new Map<
    string,
    {
      listeners: Map<string, Set<(bytes: Uint8Array, peerId: string) => void>>;
      statusListeners: Set<(status: { state: string; connectedPeerCount: number }) => void>;
    }
  >();

  public createTransport(peerId: string): P2pFileTransport {
    const entry = {
      listeners: new Map<string, Set<(bytes: Uint8Array, peerId: string) => void>>(),
      statusListeners: new Set<(status: { state: string; connectedPeerCount: number }) => void>(),
    };
    this.peers.set(peerId, entry);

    const notifyAll = () => {
      for (const [, p] of this.peers.entries()) {
        const count = this.peers.size - 1;
        for (const fn of [...p.statusListeners]) {
          fn({ state: count > 0 ? 'connected' : 'idle', connectedPeerCount: count });
        }
      }
    };
    queueMicrotask(notifyAll);

    return {
      peerId,
      getConnectedPeerIds: () => [...this.peers.keys()].filter((id) => id !== peerId),
      sendToPeer: (remotePeerId: string, topic: string, bytes: Uint8Array) => {
        const target = this.peers.get(remotePeerId);
        if (!target) return false;
        const set = target.listeners.get(topic);
        if (set) {
          for (const fn of [...set]) {
            queueMicrotask(() => fn(bytes.slice(), peerId));
          }
        }
        return true;
      },
      onDirectMessage: (topic, listener) => {
        let set = entry.listeners.get(topic);
        if (!set) {
          set = new Set();
          entry.listeners.set(topic, set);
        }
        set.add(listener);
        return () => set!.delete(listener);
      },
      onStatusChange: (listener) => {
        entry.statusListeners.add(listener);
        return () => entry.statusListeners.delete(listener);
      },
    };
  }
}

async function flushTicks(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe('Group Space Sync & Invites', () => {
  it('joins via mol-invite:, 1-click /join#<secret>, and /join#g=..., persisting in 0600 groups.json', async () => {
    const dir = await makeTempDir();
    const deviceSign = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const steward = generateEd25519KeyPair();
    const groupSpace = generateEd25519KeyPair();
    const groupDropbox = generateX25519KeyPair();

    // Mock transient chat-invites & dropbox endpoints in memory
    const invites = new Map<string, unknown>();
    let lastJoinReplyToken = '';

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (init?.method === 'POST' && url.endsWith('/api/v1/chat-invites')) {
        const body = JSON.parse(String(init.body)) as { replyToken: string; encryptedInvite: unknown };
        invites.set(body.replyToken, body.encryptedInvite);
        return new Response(
          JSON.stringify({ ok: true, expiresAt: new Date(Date.now() + 60_000).toISOString() }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/api/v1/chat-invites/')) {
        const token = decodeURIComponent(url.split('/api/v1/chat-invites/')[1]!);
        const stored = invites.get(token);
        if (!stored) {
          return new Response(JSON.stringify({ status: 'pending' }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(
          JSON.stringify({
            status: 'ready',
            encryptedInvite: stored,
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (init?.method === 'POST' && url.endsWith('/api/dropbox')) {
        return new Response(
          JSON.stringify({
            id: 'drop-1',
            receivedAt: new Date().toISOString(),
            expiresAt: new Date(Date.now() + 60_000).toISOString(),
          }),
          {
            status: 200,
            headers: { 'content-type': 'application/json' },
          },
        );
      }
      return new Response('Not found', { status: 404 });
    };

    const http = new ShimHttpClient({ baseUrl: 'https://app.molpub.online', fetchImpl: mockFetch });
    http.setToken('steward-token');

    // A. Direct mol-invite:...
    const directCap = issueCapabilityToken({
      spaceDid: groupSpace.did,
      issuer: steward,
      audienceDid: deviceSign.did,
      caps: buildGroupMemberCapabilities({ memberDid: deviceSign.did, preset: 'contributor' }),
    });
    const directCode = encodeSpaceMemberInvite({
      spaceDid: groupSpace.did,
      label: 'Study Group',
      role: 'member',
      capability: directCap,
      issuedAt: new Date().toISOString(),
    });
    const joinedA = await joinGroupFromInviteInput({
      rawInput: directCode,
      httpClient: http,
      deviceSign,
      deviceX25519,
      deviceLabel: 'Linux Node',
    });
    await saveJoinedGroup(dir, joinedA);
    const stat = await fs.stat(getGroupsKeystorePath(dir));
    expect(stat.mode & 0o777).toBe(0o600);
    expect(await loadJoinedGroups(dir)).toHaveLength(1);

    // B. 1-click invite link (/join#<secret>)
    const inviteSign = generateEd25519KeyPair();
    const inviteX = generateX25519KeyPair();
    const oneClickCap = issueCapabilityToken({
      spaceDid: groupSpace.did,
      issuer: steward,
      audienceDid: inviteSign.did,
      caps: buildGroupMemberCapabilities({ memberDid: inviteSign.did, preset: 'read-only' }),
    });
    const publishedOneClick = await publishOneClickSpaceInvite({
      httpClient: http,
      senderDid: steward.did,
      origin: 'https://app.molpub.online',
      bundle: {
        spaceDid: groupSpace.did,
        label: 'Study Group',
        role: 'member',
        capability: oneClickCap,
        inviteSignPrivateKey: toBase64Url(inviteSign.privateKey),
        inviteX25519PrivateKey: toBase64Url(inviteX.privateKey),
        issuedAt: new Date().toISOString(),
      },
    });
    const joinedB = await joinGroupFromInviteInput({
      rawInput: publishedOneClick.inviteUrl,
      httpClient: http,
      deviceSign,
      deviceX25519,
      deviceLabel: 'Linux Node',
    });
    expect(joinedB.actorSignPrivateKey).toBe(toBase64Url(inviteSign.privateKey));

    // C. Public group join link (/join#g=...)
    const publicLink = encodePublicGroupInviteUrl('https://app.molpub.online', {
      s: groupSpace.did,
      k: toBase64Url(groupDropbox.publicKey),
      l: 'Open Collective',
      r: 'member',
    });
    const joinedC = await joinGroupFromInviteInput({
      rawInput: publicLink,
      httpClient: http,
      deviceSign,
      deviceX25519,
      deviceLabel: 'Linux Node',
      pollIntervalMs: 50,
      timeoutMs: 2_000,
      onPendingApproval: ({ replyToken }) => {
        lastJoinReplyToken = replyToken;
      },
      sleep: async () => {
        await publishGroupJoinApproval({
          httpClient: http,
          replyToken: lastJoinReplyToken,
          requesterX25519PubKey: toBase64Url(deviceX25519.publicKey),
          senderDid: steward.did,
          approval: {
            spaceDid: groupSpace.did,
            label: 'Open Collective',
            role: 'member',
            capability: directCap,
            approvedAt: new Date().toISOString(),
          },
        });
      },
    });
    expect(joinedC.label).toBe('Open Collective');

    expect(await removeJoinedGroup(dir, groupSpace.did)).toBe(true);
    expect(await loadJoinedGroups(dir)).toHaveLength(0);
  });

  it('syncs Habitat and a joined Group Space concurrently, respecting read-only Group permissions', async () => {
    const dataDir = await makeTempDir();
    const nodeSign = generateEd25519KeyPair();
    const nodeX25519 = generateX25519KeyPair();
    const billingKey = generateEd25519KeyPair();

    // 1. Habitat Space
    const habSpaceKey = generateEd25519KeyPair();
    const habSteward = generateEd25519KeyPair();
    const habStewardX = generateX25519KeyPair();
    const habDropbox = generateX25519KeyPair();
    const habStore = new WillowSpaceStore({ spaceDid: habSpaceKey.did, defaultSigner: habSteward });
    const habClient = await SpaceClient.createSpace({
      store: habStore,
      spaceKeyPair: habSpaceKey,
      initialSteward: habSteward,
      initialStewardX25519: habStewardX,
      dropboxKeyPair: habDropbox,
      initialApps: [
        { appId: DEFAULT_FILES_APP_ID, schemaUri: FILE_RECORD_SCHEMA_URI, visibility: ['private'], allowedRoles: ['steward', 'member'] },
      ],
    });
    const habAuth = await habClient.authorizeDevice({
      deviceDid: nodeSign.did,
      deviceX25519PublicKey: nodeX25519.publicKey,
      recipients: [{ did: habSteward.did, x25519PublicKey: habStewardX.publicKey }],
    });
    const encodedHabEpochs: Record<string, string> = {};
    for (const [k, v] of Object.entries(habAuth.historicalEpochKeys)) {
      encodedHabEpochs[k] = toBase64Url(v);
    }

    const identity = decodeNodeKeystore(
      buildKeystoreFromPairing({
        serverUrl: 'https://app.molpub.online',
        appBaseUrl: 'https://app.molpub.online',
        deviceLabel: 'Multi-Space Node',
        deviceSign: nodeSign,
        deviceX25519: nodeX25519,
        bundle: {
          mode: 'sovereign-local',
          spaceDid: habSpaceKey.did,
          stewardDid: habSteward.did,
          stewardX25519PubKey: toBase64Url(habStewardX.publicKey),
          subdomain: 'alice',
          billingAuthPrivateKey: toBase64Url(billingKey.privateKey),
          rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
          dropboxPrivateKey: toBase64Url(habDropbox.privateKey),
          historicalEpochKeys: encodedHabEpochs,
        },
      }),
    );

    // 2. Group Space with read-only permissions for the node
    const grpSpaceKey = generateEd25519KeyPair();
    const grpSteward = generateEd25519KeyPair();
    const grpStewardX = generateX25519KeyPair();
    const grpDropbox = generateX25519KeyPair();
    const grpStore = new WillowSpaceStore({ spaceDid: grpSpaceKey.did, defaultSigner: grpSteward });
    const grpClient = await SpaceClient.createSpace({
      store: grpStore,
      spaceKeyPair: grpSpaceKey,
      initialSteward: grpSteward,
      initialStewardX25519: grpStewardX,
      dropboxKeyPair: grpDropbox,
      initialApps: [
        { appId: DEFAULT_FILES_APP_ID, schemaUri: FILE_RECORD_SCHEMA_URI, visibility: ['private'], allowedRoles: ['steward', 'member'] },
        { appId: DEFAULT_DOCS_APP_ID, schemaUri: DOC_RECORD_SCHEMA_URI, visibility: ['private'], allowedRoles: ['steward', 'member'] },
      ],
    });
    await grpClient.addMember({
      targetDid: nodeSign.did,
      targetX25519PublicKey: nodeX25519.publicKey,
      role: 'member',
      kind: 'device',
      recipients: [{ did: grpSteward.did, x25519PublicKey: grpStewardX.publicKey }],
    });

    const grpFiles = new FilesApp({ space: grpClient });
    const grpBlob = new Uint8Array(8192).fill(7);
    const grpSha = await computeSha256Hex(grpBlob);
    await grpFiles.publishFile({
      name: 'syllabus.pdf',
      folder: 'Lectures',
      sizeBytes: grpBlob.byteLength,
      sha256: grpSha,
      chunkSize: 4096,
    });

    const grpDocs = new DocsApp({ space: grpClient });
    await grpDocs.createDoc({
      title: 'README',
      body: '# Classroom Notes\n\nWelcome!',
    });

    const readOnlyCap = issueCapabilityToken({
      spaceDid: grpSpaceKey.did,
      issuer: grpSteward,
      audienceDid: nodeSign.did,
      caps: buildGroupMemberCapabilities({ memberDid: nodeSign.did, preset: 'read-only' }),
    });

    // 3. Pair mock transports
    const [habPeerTx, habNodeTx] = createPairedSyncTransports();
    const unsubHab = habPeerTx.onFrame(async () => {
      await habPeerTx.send(await habStore.exportArchive());
    });

    const [grpPeerTx, grpNodeTx] = createPairedSyncTransports();
    const unsubGrp = grpPeerTx.onFrame(async () => {
      await grpPeerTx.send(await grpStore.exportArchive());
    });

    const grpHub = new MockEphemeralHub();
    const grpMesh = new MockP2pMesh();
    const grpPeerStorage = new MemoryFileStorage();
    await grpPeerStorage.putFile(grpSpaceKey.did, grpSha, grpBlob);
    const grpPeerEngine = new SpaceFileTransferEngine({
      spaceDid: grpSpaceKey.did,
      storage: grpPeerStorage,
      ephemeral: grpHub.createChannel('grp-steward'),
      transport: grpMesh.createTransport('grp-steward'),
    });
    await grpPeerEngine.start();

    const syncRoot = path.join(dataDir, 'sync');
    const config = createDefaultNodeConfig(syncRoot);
    const daemon = new MolecularNodeDaemon({
      dataDir,
      identity,
      config,
      joinedGroups: [
        {
          spaceDid: grpSpaceKey.did,
          label: 'Bio 101',
          role: 'member',
          capability: readOnlyCap,
          joinedAt: new Date().toISOString(),
        },
      ],
      syncTransportOverride: habNodeTx,
      enableWebRtc: false,
      groupTransportOverrides: {
        [grpSpaceKey.did]: {
          syncTransport: grpNodeTx,
          ephemeral: grpHub.createChannel('grp-node'),
          p2pTransport: grpMesh.createTransport('grp-node'),
        },
      },
      syncIntervalMs: 0,
      logger: { info: () => {}, warn: () => {}, error: () => {} },
    });

    await daemon.start();
    await flushTicks();
    await daemon.runSyncCycle();
    await flushTicks();

    // Group P2P file fetched, verified, and materialized as 0444 under groups/bio-101/files/Lectures/syllabus.pdf
    const groupFilePath = path.join(syncRoot, 'groups', 'bio-101', 'files', 'Lectures', 'syllabus.pdf');
    expect((await fs.stat(groupFilePath)).mode & 0o777).toBe(0o444);

    // Group Doc materialized as 0444 under groups/bio-101/docs/README.md
    const groupDocPath = path.join(syncRoot, 'groups', 'bio-101', 'docs', 'README.md');
    expect(await fs.readFile(groupDocPath, 'utf8')).toBe('# Classroom Notes\n\nWelcome!');

    // Read-only member dropping an untracked file locally does NOT attempt to publish to Group Space
    await fs.writeFile(path.join(syncRoot, 'groups', 'bio-101', 'files', 'local-only.txt'), 'ignored', 'utf8');
    await daemon.runSyncCycle();
    expect(await grpFiles.listFiles()).toHaveLength(1);

    const status = await daemon.getStatus();
    expect(status.groupCount).toBe(1);
    expect(status.spaces).toHaveLength(2);

    await daemon.stop();
    unsubHab();
    unsubGrp();
    grpPeerEngine.close();
    await habStore.close();
    await grpStore.close();
  });

  it('supports CLI groups card, join, list, spaces list, and remove', async () => {
    const dataDir = await makeTempDir();
    const deviceSign = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const habSpace = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX = generateX25519KeyPair();
    const billing = generateEd25519KeyPair();
    const dropbox = generateX25519KeyPair();

    const ks = buildKeystoreFromPairing({
      serverUrl: 'https://app.molpub.online',
      appBaseUrl: 'https://app.molpub.online',
      deviceLabel: 'CLI Group Node',
      deviceSign,
      deviceX25519,
      bundle: {
        mode: 'sovereign-local',
        spaceDid: habSpace.did,
        stewardDid: steward.did,
        stewardX25519PubKey: toBase64Url(stewardX.publicKey),
        subdomain: 'cli-user',
        billingAuthPrivateKey: toBase64Url(billing.privateKey),
        rootManifestEncryptionKey: toBase64Url(randomBytes(32)),
        dropboxPrivateKey: toBase64Url(dropbox.privateKey),
        historicalEpochKeys: { '1': toBase64Url(randomBytes(32)) },
      },
    });
    await saveNodeKeystore(dataDir, ks);

    const cardOut: string[] = [];
    expect(
      await runNodeCli(['groups', 'card', '--data-dir', dataDir, '--json'], {
        stdout: (l) => cardOut.push(l),
      }),
    ).toBe(0);
    const parsedCard = parseMemberIdentityCard(
      (JSON.parse(cardOut.join('\n')) as { card: string }).card,
    );
    expect(parsedCard.did).toBe(deviceSign.did);

    const grpSpace = generateEd25519KeyPair();
    const cap = issueCapabilityToken({
      spaceDid: grpSpace.did,
      issuer: steward,
      audienceDid: deviceSign.did,
      caps: buildGroupMemberCapabilities({ memberDid: deviceSign.did, preset: 'contributor' }),
    });
    const invite = encodeSpaceMemberInvite({
      spaceDid: grpSpace.did,
      label: 'Design Collective',
      role: 'member',
      capability: cap,
      issuedAt: new Date().toISOString(),
    });

    expect(
      await runNodeCli(['groups', 'join', invite, '--data-dir', dataDir, '--json'], {
        stdout: () => {},
      }),
    ).toBe(0);

    const spacesOut: string[] = [];
    expect(
      await runNodeCli(['spaces', 'list', '--data-dir', dataDir, '--json'], {
        stdout: (l) => spacesOut.push(l),
      }),
    ).toBe(0);
    const spacesJson = JSON.parse(spacesOut.join('\n')) as {
      spaces: Array<{ spaceDid: string; kind: string }>;
    };
    expect(spacesJson.spaces.map((s) => s.kind)).toEqual(['homestead', 'group']);

    expect(
      await runNodeCli(['groups', 'remove', grpSpace.did, '--data-dir', dataDir, '--json'], {
        stdout: () => {},
      }),
    ).toBe(0);
    expect(await loadJoinedGroups(dataDir)).toHaveLength(0);
  });

  it('skips pre-join undecryptable Group epochs cleanly and decrypts them when historicalEpochKeys are handed off', async () => {
    const habSpace = generateEd25519KeyPair();
    const grpSpace = generateEd25519KeyPair();
    const steward = generateEd25519KeyPair();
    const stewardX = generateX25519KeyPair();
    const deviceSign = generateEd25519KeyPair();
    const deviceX25519 = generateX25519KeyPair();
    const billing = generateEd25519KeyPair();
    const dropbox = generateX25519KeyPair();

    // Habitat store
    const habStore = new WillowSpaceStore({ spaceDid: habSpace.did, defaultSigner: steward });
    const habClient = await SpaceClient.createSpace({
      store: habStore,
      spaceKeyPair: habSpace,
      initialSteward: steward,
      initialStewardX25519: stewardX,
      dropboxKeyPair: dropbox,
    });
    const habAuth = await habClient.authorizeDevice({
      deviceDid: deviceSign.did,
      deviceX25519PublicKey: deviceX25519.publicKey,
      recipients: [{ did: steward.did, x25519PublicKey: stewardX.publicKey }],
    });

    // Group store: create epoch 1 doc BEFORE adding the node
    const grpStore = new WillowSpaceStore({ spaceDid: grpSpace.did, defaultSigner: steward });
    const grpClient = await SpaceClient.createSpace({
      store: grpStore,
      spaceKeyPair: grpSpace,
      initialSteward: steward,
      initialStewardX25519: stewardX,
      dropboxKeyPair: generateX25519KeyPair(),
    });
    const grpDocs = new DocsApp({ space: grpClient, appId: DEFAULT_DOCS_APP_ID });
    await grpDocs.createDoc({ title: 'Epoch 1 Archive', body: '# Pre-join content' });

    // Add node at epoch 2, then write epoch 2 doc
    await grpClient.addMember({
      targetDid: deviceSign.did,
      targetX25519PublicKey: deviceX25519.publicKey,
      role: 'member',
      recipients: [{ did: steward.did, x25519PublicKey: stewardX.publicKey }],
    });
    await grpDocs.createDoc({ title: 'Epoch 2 Update', body: '# Post-join content' });

    const grpCap = issueCapabilityToken({
      spaceDid: grpSpace.did,
      issuer: steward,
      audienceDid: deviceSign.did,
      caps: buildGroupMemberCapabilities({ memberDid: deviceSign.did, preset: 'contributor' }),
    });

    // Case A: Join WITHOUT historicalEpochKeys — daemon must start cleanly, create folder, and sync epoch 2 doc
    const dataDirA = await makeTempDir();
    const syncRootA = path.join(dataDirA, 'Molecular');
    const [habTxA1, habTxA2] = createPairedSyncTransports();
    const unsubHabA = habTxA1.onFrame(async () => {
      await habTxA1.send(await habStore.exportArchive());
    });
    const [grpTxA1, grpTxA2] = createPairedSyncTransports();
    const unsubGrpA = grpTxA1.onFrame(async () => {
      await grpTxA1.send(await grpStore.exportArchive());
    });

    const daemonA = new MolecularNodeDaemon({
      dataDir: dataDirA,
      config: createDefaultNodeConfig(syncRootA),
      identity: {
        serverUrl: 'https://app.molpub.online',
        appBaseUrl: 'https://app.molpub.online',
        deviceLabel: 'Node A',
        spaceDid: habSpace.did,
        stewardDid: steward.did,
        subdomain: 'alice',
        quotaBytes: 1024 * 1024,
        deviceSign,
        deviceX25519,
        billingAuthKey: billing,
        rootManifestEncryptionKey: randomBytes(32),
        historicalEpochKeys: habAuth.historicalEpochKeys,
      },
      joinedGroups: [
        {
          spaceDid: grpSpace.did,
          label: 'Legacy Group',
          role: 'member',
          capability: grpCap,
          joinedAt: new Date().toISOString(),
        },
      ],
      syncTransportOverride: habTxA2,
      groupTransportOverrides: {
        [grpSpace.did]: { syncTransport: grpTxA2 },
      },
      enableWebRtc: false,
      syncIntervalMs: 0,
      logger: { info: () => {}, warn: () => {}, error: () => {} },
    });

    await daemonA.start();
    await flushTicks();

    const docsDirA = path.join(syncRootA, 'groups', 'legacy-group', 'docs');
    const filesA = await fs.readdir(docsDirA);
    expect(filesA).toEqual(['Epoch 2 Update.md']);
    await daemonA.stop();
    unsubHabA();
    unsubGrpA();

    // Case B: Join WITH historicalEpochKeys exported by Steward — both epoch 1 and epoch 2 docs materialize
    const unlocked = await grpClient.exportUnlockedEpochKeys();
    const encodedHistory: Record<string, string> = {};
    for (const [epochIdStr, keyBytes] of Object.entries(unlocked)) {
      encodedHistory[epochIdStr] = toBase64Url(keyBytes);
    }

    const dataDirB = await makeTempDir();
    const syncRootB = path.join(dataDirB, 'Molecular');
    const [habTxB1, habTxB2] = createPairedSyncTransports();
    const unsubHabB = habTxB1.onFrame(async () => {
      await habTxB1.send(await habStore.exportArchive());
    });
    const [grpTxB1, grpTxB2] = createPairedSyncTransports();
    const unsubGrpB = grpTxB1.onFrame(async () => {
      await grpTxB1.send(await grpStore.exportArchive());
    });

    const daemonB = new MolecularNodeDaemon({
      dataDir: dataDirB,
      config: createDefaultNodeConfig(syncRootB),
      identity: {
        serverUrl: 'https://app.molpub.online',
        appBaseUrl: 'https://app.molpub.online',
        deviceLabel: 'Node B',
        spaceDid: habSpace.did,
        stewardDid: steward.did,
        subdomain: 'alice',
        quotaBytes: 1024 * 1024,
        deviceSign,
        deviceX25519,
        billingAuthKey: billing,
        rootManifestEncryptionKey: randomBytes(32),
        historicalEpochKeys: habAuth.historicalEpochKeys,
      },
      joinedGroups: [
        {
          spaceDid: grpSpace.did,
          label: 'Legacy Group',
          role: 'member',
          capability: grpCap,
          historicalEpochKeys: encodedHistory,
          joinedAt: new Date().toISOString(),
        },
      ],
      syncTransportOverride: habTxB2,
      groupTransportOverrides: {
        [grpSpace.did]: { syncTransport: grpTxB2 },
      },
      enableWebRtc: false,
      syncIntervalMs: 0,
      logger: { info: () => {}, warn: () => {}, error: () => {} },
    });

    await daemonB.start();
    await flushTicks();

    const docsDirB = path.join(syncRootB, 'groups', 'legacy-group', 'docs');
    const filesB = (await fs.readdir(docsDirB)).sort();
    expect(filesB).toEqual(['Epoch 1 Archive.md', 'Epoch 2 Update.md']);
    expect(await fs.readFile(path.join(docsDirB, 'Epoch 1 Archive.md'), 'utf8')).toBe(
      '# Pre-join content',
    );
    await daemonB.stop();
    unsubHabB();
    unsubGrpB();
    await habStore.close();
    await grpStore.close();
  });
});
