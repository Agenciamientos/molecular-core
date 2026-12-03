import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { AppointmentsApp, BOOKING_REQUEST_SCHEMA_URI } from '@molecular/app-appointments';
import { DEFAULT_FEED_APP_ID, FeedApp } from '@molecular/app-feed';
import { InboxApp } from '@molecular/app-inbox';
import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  bytesToUtf8,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  issueCapabilityToken,
  type RootManifest,
  sealDropBoxEnvelope,
  type SiteDocument,
  toBase64Url,
  utf8ToBytes,
} from '@molecular/protocol';
import {
  CustodialIdentityShim,
  HttpChatInviteShim,
  HttpDropBoxShim,
  HttpMediaShim,
  HttpRootManifestShim,
  QuotaExceededError,
  ShimHttpClient,
  ShimHttpError,
  solvePowChallenge,
  SovereignIdentityShim,
  submitDropBoxEnvelope,
  WebSocketRelaySyncShim,
} from '@molecular/shims';
import sharp from 'sharp';
import { afterEach, describe, expect, it } from 'vitest';

import { createAdminPlugin } from '../src/admin/index.js';
import {
  createMolecularServer,
  MemoryMailer,
  MemoryObjectStorageAdapter,
  MemoryPushSender,
  type MolecularServerInstance,
} from '../src/index.js';
import { createStorefrontPlugin } from '../src/storefront/index.js';

const activeServers: MolecularServerInstance[] = [];
const tempDirs: string[] = [];

async function startTestServer(overrides?: {
  defaultFreeNvmeBytes?: number;
  defaultFreeS3Bytes?: number;
  powDifficulty?: number;
  botMode?: 'none' | 'pow';
}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-srv-e2e-'));
  tempDirs.push(dir);

  const mailer = new MemoryMailer();
  const pushSender = new MemoryPushSender();
  const objectStorage = new MemoryObjectStorageAdapter();

  const admin = createAdminPlugin();
  const server = await createMolecularServer({
    config: {
      host: '127.0.0.1',
      port: 0,
      coreDomain: 'app.localhost',
      storefrontDomain: 'sites.localhost',
      dataDir: dir,
      allowDevHostHeader: true,
      defaultFreeNvmeBytes: overrides?.defaultFreeNvmeBytes ?? 2 * 1024 * 1024,
      defaultFreeS3Bytes: overrides?.defaultFreeS3Bytes ?? 10 * 1024 * 1024,
      botChallenge: {
        mode: overrides?.botMode ?? 'pow',
        powDifficulty: overrides?.powDifficulty ?? 8,
      },
    },
    mailer,
    pushSender,
    objectStorage,
    plugins: [createStorefrontPlugin(), admin.plugin],
  });

  const baseUrl = await server.start();
  // Update publicBaseUrl to match ephemeral bound port for media upload grants
  server.config.publicBaseUrl = baseUrl;
  activeServers.push(server);

  return { server, adminService: admin.adminService!, baseUrl, mailer, pushSender, objectStorage };
}

afterEach(async () => {
  while (activeServers.length > 0) {
    const srv = activeServers.pop()!;
    await srv.close();
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

async function createSampleSpace() {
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
        appId: 'storefront',
        schemaUri: 'https://molecular.spec/apps/storefront/site.v1.schema.json',
        visibility: ['public-read'],
        allowedRoles: ['steward'],
      },
      {
        appId: 'appointments',
        schemaUri: BOOKING_REQUEST_SCHEMA_URI,
        visibility: ['private', 'public-dropbox'],
        allowedRoles: ['steward'],
      },
    ],
  });

  return { spaceKey, steward, stewardX25519, dropboxKey, store, client };
}

describe('Single-VPS Helper Server + Client Shims E2E', () => {
  it('authenticates sovereign keys, blind-seeds over WebSocket, renders subdomain site.json with strict isolation, and recovers on a fresh device', async () => {
    const { server, adminService, baseUrl } = await startTestServer();
    const httpClient = new ShimHttpClient({ baseUrl });
    const identity = new SovereignIdentityShim({ httpClient });
    await identity.unlock();

    expect(identity.getSessionToken()).toBeTruthy();

    const { spaceKey, steward, stewardX25519, dropboxKey, store, client } =
      await createSampleSpace();
    const appointments = new AppointmentsApp(client);

    const siteDoc: SiteDocument = {
      version: 1,
      spaceDid: spaceKey.did,
      dropboxPubKey: toBase64Url(dropboxKey.publicKey),
      profile: {
        name: 'Clínica Dental Pérez',
        tagline: 'Odontología preventiva & estética',
        locale: 'es-GT',
        timezone: 'America/Guatemala',
      },
      services: [
        {
          id: 'svc-checkup',
          name: 'Consulta General',
          description: 'Revisión completa.',
          durationMinutes: 30,
          price: { amount: 25, currency: 'USD' },
        },
      ],
      openingHours: [
        { dayOfWeek: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri'], opens: '09:00', closes: '17:00' },
      ],
      busySlots: [],
      contactEnabled: true,
    };
    await appointments.saveStorefront(siteDoc);
    await client.putAppJson('notes', 'private-1', { secret: 'Owner Eyes Only' }, 'private');

    // Upgrade account to Starter so it can claim a clean vanity subdomain without the 3-letter free suffix
    const accounts = server.controlDb.listAccounts();
    expect(accounts).toHaveLength(1);
    adminService.updateAccountPlan(accounts[0]!.id, {
      planTier: 'starter',
      reason: 'test-upgrade',
      actor: 'test',
    });

    // Register space + claim clean vanity subdomain
    const relay = new WebSocketRelaySyncShim({ httpClient });
    const registered = await relay.registerSpace({
      spaceDid: spaceKey.did,
      subdomain: 'clinicaperez',
    });
    expect(registered.subdomain).toBe('clinicaperez');

    // Sync local store -> VPS blind seeder over WebSocket
    const transport = await relay.connect([spaceKey.did]);
    await store.sync(transport);
    await relay.disconnect();

    // 1. Subdomain HTTP gateway renders validated site.json with JSON-LD & strict CSP
    const storefrontRes = await fetch(`${baseUrl}/`, {
      headers: { 'x-molecular-host': 'clinicaperez.sites.localhost' },
    });
    expect(storefrontRes.status).toBe(200);
    expect(storefrontRes.headers.get('content-security-policy')).toContain("default-src 'none'");
    const html = await storefrontRes.text();
    expect(html).toContain('Clínica Dental Pérez');
    expect(html).toContain('application/ld+json');
    expect(html).toContain('LocalBusiness');
    expect(html).toContain('/assets/storefront-dropbox.js');
    expect(html).not.toContain('Owner Eyes Only');

    // 1a. Paid Starter space pathed URL 301-redirects cleanly to its dedicated subdomain
    const redirectRes = await fetch(`${baseUrl}/@clinicaperez`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
      redirect: 'manual',
    });
    expect(redirectRes.status).toBe(301);
    expect(redirectRes.headers.get('location')).toBe('http://clinicaperez.sites.localhost/');

    // 1b. Static WebView Drop-Box client script is served cleanly
    const scriptRes = await fetch(`${baseUrl}/assets/storefront-dropbox.js`, {
      headers: { 'x-molecular-host': 'clinicaperez.sites.localhost' },
    });
    expect(scriptRes.status).toBe(200);
    expect(scriptRes.headers.get('content-type')).toContain('application/javascript');
    expect((await scriptRes.text()).length).toBeGreaterThan(1000);

    // 2. Two-domain isolation: core API endpoints must NOT be accessible on storefront host
    const isolatedApiRes = await fetch(`${baseUrl}/api/v1/account/quota`, {
      headers: {
        'x-molecular-host': 'clinicaperez.sites.localhost',
        Authorization: `Bearer ${identity.getSessionToken()}`,
      },
    });
    expect(isolatedApiRes.status).toBe(404);

    // 3. Fresh device recovers encrypted private data from blind seeder
    const freshStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: steward });
    const transport2 = await relay.connect([spaceKey.did]);
    await freshStore.sync(transport2);
    await relay.disconnect();

    const recoveredClient = new SpaceClient({
      store: freshStore,
      actor: steward,
      actorX25519: stewardX25519,
      dropboxKeyPair: dropboxKey,
    });
    const recoveredSecret = await recoveredClient.getAppJson<{ secret: string }>(
      'notes',
      'private-1',
      'private',
    );
    expect(recoveredSecret).toEqual({ secret: 'Owner Eyes Only' });
  });

  it('enforces per-account NVMe quotas and physically reclaims server disk space after Willow prefix pruning', async () => {
    const { baseUrl } = await startTestServer({ defaultFreeNvmeBytes: 8_000 });
    const httpClient = new ShimHttpClient({ baseUrl });
    const identity = new SovereignIdentityShim({ httpClient });
    await identity.unlock();

    const { spaceKey, store, client } = await createSampleSpace();
    const relay = new WebSocketRelaySyncShim({ httpClient });
    await relay.registerSpace({ spaceDid: spaceKey.did });

    // Initial sync within quota
    await client.putAppJson('notes', 'item-1', { text: 'X'.repeat(2_000) }, 'private');
    const t1 = await relay.connect([spaceKey.did]);
    await store.sync(t1);

    const quotaAfterInitial = await relay.getQuotaStatus();
    expect(quotaAfterInitial.nvmeUsedBytes).toBeGreaterThan(2_000);
    expect(quotaAfterInitial.nvmeLimitBytes).toBe(8_000);

    // Push oversized write exceeding 8 KB quota -> server rejects with quota_exceeded frame
    await client.putAppJson('notes', 'huge', { text: 'Y'.repeat(10_000) }, 'private');
    const quotaRejections: QuotaExceededError[] = [];
    relay.onQuotaRejection((err) => quotaRejections.push(err));

    const oversizedArchive = await store.exportArchive();
    await t1.send(oversizedArchive);

    // Wait briefly for server quota_exceeded response frame
    await new Promise((r) => setTimeout(r, 80));
    expect(quotaRejections.length).toBe(1);
    expect(quotaRejections[0]!.nvmeLimitBytes).toBe(8_000);

    // Now prune /apps/notes locally and sync the 0-byte prune tombstone -> must succeed and reclaim physical bytes!
    await store.prune('/apps/notes');
    await store.sync(t1);
    await relay.disconnect();

    await relay.requestServerPrune(spaceKey.did, '/apps/notes');
    const quotaAfterPrune = await relay.getQuotaStatus();
    expect(quotaAfterPrune.nvmeUsedBytes).toBeLessThan(quotaAfterInitial.nvmeUsedBytes);
  });

  it('handles generic HPKE Drop-Box ingress with PoW challenge, content-free VAPID push, stale subscription cleanup, and signed ACK deletion', async () => {
    const { baseUrl, pushSender } = await startTestServer({ botMode: 'pow', powDifficulty: 8 });
    const httpClient = new ShimHttpClient({ baseUrl });
    const identity = new SovereignIdentityShim({ httpClient });
    await identity.unlock();

    const { spaceKey, steward, dropboxKey, store, client } = await createSampleSpace();
    const relay = new WebSocketRelaySyncShim({ httpClient });
    await relay.registerSpace({ spaceDid: spaceKey.did, subdomain: 'barber' });

    // Sync control log to blind seeder so ACK signature authorization is verified against Space membership
    const transport = await relay.connect([spaceKey.did]);
    await store.sync(transport);
    await relay.disconnect();

    const dropboxShim = new HttpDropBoxShim({ httpClient, ackSigner: steward });
    expect((await dropboxShim.getVapidPublicKey()).enabled).toBe(true);

    // Register one active push subscription and one stale (410) subscription
    await dropboxShim.registerWebPush(spaceKey.did, {
      endpoint: 'https://push.example/active-1',
      keys: { p256dh: 'p256dh-key-1', auth: 'auth-key-1' },
    });
    await dropboxShim.registerWebPush(spaceKey.did, {
      endpoint: 'https://push.example/stale-410',
      keys: { p256dh: 'p256dh-key-2', auth: 'auth-key-2' },
    });
    pushSender.staleEndpoints.add('https://push.example/stale-410');

    // Visitor seals HPKE booking envelope
    const envelope = await sealDropBoxEnvelope({
      spaceDid: spaceKey.did,
      recipientX25519PublicKey: dropboxKey.publicKey,
      payload: {
        appId: 'appointments',
        schema: BOOKING_REQUEST_SCHEMA_URI,
        senderDid: null,
        body: {
          serviceId: 'svc-cut',
          requestedStart: '2026-12-05T14:00:00Z',
          durationMinutes: 30,
          customerName: 'Ana López',
          contact: '+502 5555-1234',
        },
      },
    });

    // Reject missing bot challenge
    await expect(
      submitDropBoxEnvelope({
        endpointUrl: `${baseUrl}/api/dropbox`,
        envelope,
      }),
    ).rejects.toMatchObject({ status: 403, code: 'BOT_CHALLENGE_FAILED' });

    // Solve PoW and submit
    const pow = await solvePowChallenge({
      spaceDid: spaceKey.did,
      challenge: 'booking-req-1',
      difficulty: 8,
    });
    const submitted = await submitDropBoxEnvelope({
      endpointUrl: `${baseUrl}/api/dropbox`,
      envelope,
      botChallenge: pow,
    });
    expect(submitted.id).toMatch(/^dbx_/);

    // Verify content-free VAPID push alert delivered (no PII!) and stale endpoint pruned
    expect(pushSender.delivered).toHaveLength(1);
    expect(pushSender.delivered[0]!.payload).toEqual({
      type: 'molecular/dropbox-wake/v1',
      spaceDid: spaceKey.did,
    });

    // Owner pulls pending item and decrypts locally
    const pending = await dropboxShim.pullPending(spaceKey.did);
    expect(pending).toHaveLength(1);
    const decrypted = await client.openDropBox(pending[0]!.envelope);
    const appointments = new AppointmentsApp(client);
    const ingested = await appointments.ingestDropBoxPayload(decrypted);
    expect(ingested.kind).toBe('appointment');

    // Unauthorized random signer cannot ACK-delete
    const intruder = generateEd25519KeyPair();
    const intruderShim = new HttpDropBoxShim({ httpClient, ackSigner: intruder });
    await expect(intruderShim.acknowledge(spaceKey.did, pending[0]!.id)).rejects.toMatchObject({
      status: 403,
      code: 'UNAUTHORIZED_ACK_SIGNER',
    });

    // Authorized steward ACK deletes buffer row
    await dropboxShim.acknowledge(spaceKey.did, pending[0]!.id);
    expect(await dropboxShim.pullPending(spaceKey.did)).toEqual([]);
  });

  it('supports custodial magic-link onboarding, client-side PIN recovery wrap, and self-custody revocation', async () => {
    const { baseUrl, mailer } = await startTestServer();
    const httpClient = new ShimHttpClient({ baseUrl });
    const custodial = new CustodialIdentityShim({ httpClient });

    // 1. Magic-link onboarding
    await custodial.requestMagicLink('owner@clinic.example');
    expect(mailer.sent).toHaveLength(1);
    const firstToken = mailer.sent[0]!.magicToken;

    const unlocked1 = await custodial.unlock({
      email: 'owner@clinic.example',
      magicToken: firstToken,
    });
    const originalMnemonic = await custodial.exportMnemonic();

    // Magic token is strictly single-use
    await expect(
      custodial.unlock({ email: 'owner@clinic.example', magicToken: firstToken }),
    ).rejects.toBeInstanceOf(ShimHttpError);

    // 2. Upgrade recovery vault to client-side PIN wrapping
    await custodial.enablePinProtection('918273');
    await custodial.lock();

    // Recover in a fresh incognito session
    const freshClient = new ShimHttpClient({ baseUrl });
    const freshCustodial = new CustodialIdentityShim({ httpClient: freshClient });
    await freshCustodial.requestMagicLink('owner@clinic.example');
    const secondToken = mailer.sent[1]!.magicToken;

    // Missing PIN fails
    await expect(
      freshCustodial.unlock({ email: 'owner@clinic.example', magicToken: secondToken }),
    ).rejects.toThrow(/PIN-protected/);

    // Request another token and unlock with correct PIN
    await freshCustodial.requestMagicLink('owner@clinic.example');
    const thirdToken = mailer.sent[2]!.magicToken;
    const unlocked2 = await freshCustodial.unlock({
      email: 'owner@clinic.example',
      magicToken: thirdToken,
      pin: '918273',
    });
    expect(unlocked2.deviceDid).toBe(unlocked1.deviceDid);
    expect(await freshCustodial.exportMnemonic()).toBe(originalMnemonic);

    // 3. Revoke custody after upgrading to self-custody
    const revoked = await freshCustodial.revokeCustody();
    expect(revoked.revoked).toBe(true);
    expect(mailer.sent).toHaveLength(3);
  });

  it('brokers image uploads through Sharp (EXIF strip + WebP re-encode), rejects fake images, enforces S3 quota, and reclaims quota on delete', async () => {
    const { baseUrl, objectStorage } = await startTestServer({ defaultFreeS3Bytes: 50_000 });
    const httpClient = new ShimHttpClient({ baseUrl });
    const identity = new SovereignIdentityShim({ httpClient });
    await identity.unlock();

    const { spaceKey } = await createSampleSpace();
    const relay = new WebSocketRelaySyncShim({ httpClient });
    await relay.registerSpace({ spaceDid: spaceKey.did });

    const mediaShim = new HttpMediaShim({ httpClient });

    // Generate a genuine PNG image with EXIF metadata
    const pngWithExif = await sharp({
      create: {
        width: 120,
        height: 80,
        channels: 3,
        background: { r: 37, g: 99, b: 235 },
      },
    })
      .withMetadata({ exif: { IFD0: { Artist: 'ShouldBeStripped' } } })
      .png()
      .toBuffer();

    const uploaded = await mediaShim.uploadAsset(
      spaceKey.did,
      new Uint8Array(pngWithExif),
      'image/png',
    );
    expect(uploaded.contentType).toBe('image/webp');
    expect(uploaded.publicUrl).toMatch(/\.webp$/);
    expect(uploaded.s3UsedBytes).toBe(uploaded.sizeBytes);
    expect(objectStorage.objects.size).toBe(1);

    // Verify stored WebP bytes contain NO EXIF metadata
    const storedObj = [...objectStorage.objects.values()][0]!;
    const storedMeta = await sharp(Buffer.from(storedObj.bytes)).metadata();
    expect(storedMeta.format).toBe('webp');
    expect(storedMeta.exif).toBeUndefined();

    // Fake HTML/script disguised as image/png must be rejected and never stored
    const fakePayload = new TextEncoder().encode('<script>alert("xss")</script>');
    await expect(
      mediaShim.uploadAsset(spaceKey.did, fakePayload, 'image/png'),
    ).rejects.toMatchObject({ status: 400, code: 'INVALID_MEDIA' });
    expect(objectStorage.objects.size).toBe(1);

    // Delete asset and confirm S3 quota drops back to 0
    await mediaShim.deleteAsset(spaceKey.did, uploaded.publicUrl);
    expect(objectStorage.objects.size).toBe(0);
    const quotaAfterDelete = await relay.getQuotaStatus();
    expect(quotaAfterDelete.s3UsedBytes).toBe(0);
  });

  it('renders public FeedApp announcements on storefront while isolating private notes, and delivers Space-to-Space InboxApp mail', async () => {
    const { baseUrl } = await startTestServer({ powDifficulty: 8 });
    const httpClient = new ShimHttpClient({ baseUrl });
    const identity = new SovereignIdentityShim({ httpClient });
    await identity.unlock();

    const { spaceKey, steward, dropboxKey, store, client } = await createSampleSpace();
    const relay = new WebSocketRelaySyncShim({ httpClient });
    const registered = await relay.registerSpace({
      spaceDid: spaceKey.did,
      subdomain: 'cedar-studio',
    });
    // Free tier receives a random 3-letter suffix and pathed access at sites.<domain>/@<handle>
    expect(registered.subdomain).toMatch(/^cedar-studio-[a-z]{3}$/);
    const freeHandle = registered.subdomain!;

    const appointments = new AppointmentsApp(client);
    const publicFeed = new FeedApp({
      space: client,
      appId: DEFAULT_FEED_APP_ID,
      mode: 'public-read',
    });
    const privateFeed = new FeedApp({
      space: client,
      appId: 'feed-private',
      mode: 'private',
    });
    const inbox = new InboxApp(client);

    const site: SiteDocument = {
      version: 1,
      spaceDid: spaceKey.did,
      dropboxPubKey: toBase64Url(dropboxKey.publicKey),
      profile: {
        name: 'Cedar & Shears Studio',
        tagline: 'Slow cuts by appointment',
        description: 'Visit our **independent** chair in the neighborhood.',
        locale: 'en',
        timezone: 'America/Mexico_City',
      },
      services: [
        {
          id: 'svc-cut',
          name: 'Classic Haircut',
          durationMinutes: 45,
          price: { amount: 35, currency: 'USD' },
        },
      ],
      gallery: [
        {
          id: 'gal-1',
          url: 'https://cdn.sites.localhost/demo/chair.webp',
          caption: 'Morning light by the chair',
        },
      ],
      sections: [
        {
          id: 'sec-offer-1',
          kind: 'offer',
          title: 'First-Visit Welcome Offer',
          badge: '15% OFF',
          body: 'Use **FIRST15** for 15% off your first visit.',
          ctaLabel: 'Claim Offer',
          ctaTarget: 'booking',
        },
      ],
      navigation: [
        { id: 'nav-home', kind: 'anchor', label: 'Home', target: 'home' },
        { id: 'nav-services', kind: 'anchor', label: 'Cuts', target: 'services' },
        {
          id: 'nav-promo',
          kind: 'tag-collection',
          label: 'Seasonal Offers',
          tag: 'promo',
          description: 'Curated **monthly** studio specials.',
          showOnHome: true,
        },
      ],
      openingHours: [{ dayOfWeek: ['Tue', 'Wed', 'Thu'], opens: '09:30', closes: '18:30' }],
      busySlots: [],
      contactEnabled: true,
    };
    await appointments.saveStorefront(site);

    const announcement = await publicFeed.post({
      title: 'Saturday Openings',
      text: 'Open **Saturday** morning! <script>alert(1)</script> [bad](javascript:alert(1))',
      authorLabel: 'Studio Host',
      tags: ['hours', 'promo'],
      images: [{ url: 'https://cdn.sites.localhost/demo/post1.webp', alt: 'Studio sign' }],
    });
    const replyPost = await publicFeed.post({
      text: 'Internal reply that should stay off the storefront top-level feed',
      replyToId: announcement.id,
    });
    await privateFeed.post({
      text: 'CONFIDENTIAL_PRIVATE_NOTE_NEVER_PUBLIC',
      tags: ['internal'],
    });

    const transport = await relay.connect([spaceKey.did]);
    await store.sync(transport);
    await relay.disconnect();

    // Free tier must NOT be served on a dedicated subdomain (paid Starter/Pro only)
    const blockedSubdomainRes = await fetch(`${baseUrl}/`, {
      headers: { 'x-molecular-host': `${freeHandle}.sites.localhost` },
    });
    expect(blockedSubdomainRes.status).toBe(404);

    // Free tier IS served on pathed storefront host (sites.localhost/@<handle>)
    const storefrontRes = await fetch(`${baseUrl}/@${freeHandle}`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
    });
    expect(storefrontRes.status).toBe(200);
    const html = await storefrontRes.text();

    expect(html).toContain('color-scheme: light;');
    expect(html).not.toContain('prefers-color-scheme: dark');
    expect(html).toContain('id="action-panel"');
    expect(html).toContain('data-open-tab="booking"');
    expect(html).toContain('data-open-tab="contact"');
    expect(html).toContain('data-book-service="svc-cut"');
    expect(html).toContain('<strong>independent</strong>');
    expect(html).toContain('First-Visit Welcome Offer');
    expect(html).toContain('15% OFF');
    expect(html).toContain('<strong>FIRST15</strong>');
    expect(html).toContain('Photo Gallery');
    expect(html).toContain('Morning light by the chair');
    expect(html).toContain('id="molecular-lightbox"');
    expect(html).toContain('class="top-nav"');
    expect(html).toContain(`href="/@${freeHandle}/posts/tag/promo"`);
    expect(html).toContain('id="collection-promo"');
    expect(html).toContain('Seasonal Offers');
    expect(html).toContain('<strong>monthly</strong>');
    expect(html).toContain('Updates &amp; Announcements');
    expect(html).toContain('Saturday Openings');
    expect(html).toContain('https://cdn.sites.localhost/demo/post1.webp');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).not.toContain('javascript:alert(1)');
    expect(html).toContain('#hours');
    expect(html).toContain('#promo');
    expect(html).not.toContain('Internal reply that should stay off the storefront top-level feed');
    expect(html).not.toContain('CONFIDENTIAL_PRIVATE_NOTE_NEVER_PUBLIC');

    // Dedicated pathed storefront Blog routes (/@<handle>/posts and /@<handle>/posts/:postId)
    const blogIndexRes = await fetch(`${baseUrl}/@${freeHandle}/posts`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
    });
    expect(blogIndexRes.status).toBe(200);
    expect(blogIndexRes.headers.get('content-security-policy')).toContain("default-src 'none'");
    const blogIndexHtml = await blogIndexRes.text();
    expect(blogIndexHtml).toContain('Blog &amp; Updates');
    expect(blogIndexHtml).toContain('Saturday Openings');
    expect(blogIndexHtml).toContain('<strong>Saturday</strong>');
    expect(blogIndexHtml).not.toContain('<script>alert(1)</script>');

    const blogPostRes = await fetch(
      `${baseUrl}/@${freeHandle}/posts/${encodeURIComponent(announcement.id)}`,
      {
        headers: { 'x-molecular-host': 'sites.localhost' },
      },
    );
    expect(blogPostRes.status).toBe(200);
    expect(blogPostRes.headers.get('content-security-policy')).toContain("default-src 'none'");
    const blogPostHtml = await blogPostRes.text();
    expect(blogPostHtml).toMatch(/<h1[^>]*>Saturday Openings<\/h1>/);
    expect(blogPostHtml).toContain('<strong>Saturday</strong>');
    expect(blogPostHtml).toContain('https://cdn.sites.localhost/demo/post1.webp');
    expect(blogPostHtml).not.toContain('<script>alert(1)</script>');

    // Tag-driven Post Collection page (/@<handle>/posts/tag/:tag)
    const tagCollectionRes = await fetch(`${baseUrl}/@${freeHandle}/posts/tag/promo`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
    });
    expect(tagCollectionRes.status).toBe(200);
    expect(tagCollectionRes.headers.get('content-security-policy')).toContain("default-src 'none'");
    const tagCollectionHtml = await tagCollectionRes.text();
    expect(tagCollectionHtml).toContain('Seasonal Offers');
    expect(tagCollectionHtml).toContain('<strong>monthly</strong>');
    expect(tagCollectionHtml).toContain('Saturday Openings');
    expect(tagCollectionHtml).toContain('aria-current="page"');

    const invalidTagRes = await fetch(`${baseUrl}/@${freeHandle}/posts/tag/BAD!TAG`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
    });
    expect(invalidTagRes.status).toBe(404);

    // Replies and invalid post IDs must return 404
    const replyRes = await fetch(
      `${baseUrl}/@${freeHandle}/posts/${encodeURIComponent(replyPost.id)}`,
      {
        headers: { 'x-molecular-host': 'sites.localhost' },
      },
    );
    expect(replyRes.status).toBe(404);
    const traversalRes = await fetch(
      `${baseUrl}/@${freeHandle}/posts/..%2Fstorefront%2Fsite.json`,
      {
        headers: { 'x-molecular-host': 'sites.localhost' },
      },
    );
    expect(traversalRes.status).toBe(404);

    // Space-to-Space encrypted mail round-trip via InboxApp.composeEnvelope + PoW + Drop-Box
    const peerSpace = await createSampleSpace();
    const envelope = await InboxApp.composeEnvelope({
      recipientSpaceDid: spaceKey.did,
      recipientDropboxPubKey: dropboxKey.publicKey,
      senderDid: peerSpace.steward.did,
      replyTo: {
        kind: 'molecular',
        spaceDid: peerSpace.spaceKey.did,
        dropboxPubKey: toBase64Url(peerSpace.dropboxKey.publicKey),
      },
      message: {
        subject: 'Neighborhood Collaboration',
        body: 'Would love to cross-list workshops next month.',
        senderName: 'Alder Music Studio',
      },
    });

    const pow = await solvePowChallenge({
      spaceDid: spaceKey.did,
      challenge: 'mail-e2e-challenge',
      difficulty: 8,
    });

    const delivered = await submitDropBoxEnvelope({
      endpointUrl: `${baseUrl}/api/dropbox`,
      envelope,
      botChallenge: pow,
    });
    expect(delivered.id).toMatch(/^dbx_/);

    const dropBoxShim = new HttpDropBoxShim({ httpClient, ackSigner: steward });
    const pending = await dropBoxShim.pullPending(spaceKey.did);
    expect(pending).toHaveLength(1);

    const ingested = await inbox.ingestEnvelope(pending[0]!.envelope, pending[0]!.receivedAt);
    expect(ingested.subject).toBe('Neighborhood Collaboration');
    expect(ingested.senderName).toBe('Alder Music Studio');
    expect(ingested.replyTo).toEqual({
      kind: 'molecular',
      spaceDid: peerSpace.spaceKey.did,
      dropboxPubKey: toBase64Url(peerSpace.dropboxKey.publicKey),
    });

    await dropBoxShim.acknowledge(spaceKey.did, pending[0]!.id);
    expect(await dropBoxShim.pullPending(spaceKey.did)).toHaveLength(0);
  });

  it('blind-syncs encrypted RootManifest with optimistic revision concurrency', async () => {
    const { baseUrl } = await startTestServer();
    const httpClient = new ShimHttpClient({ baseUrl });
    const identity = new SovereignIdentityShim({ httpClient });
    const unlocked = await identity.unlock();
    const manifestKey = await unlocked.getRootManifestKey();
    const manifestShim = new HttpRootManifestShim({ http: httpClient });

    // Unauthenticated manifest fetch must fail with 401
    const unauthRes = await fetch(`${baseUrl}/api/v1/account/manifest`);
    expect(unauthRes.status).toBe(401);

    // Initially empty
    expect(await manifestShim.pull(manifestKey)).toBeNull();

    const spaceKey = generateEd25519KeyPair();
    const deviceKey = generateEd25519KeyPair();
    const initialManifest: RootManifest = {
      version: 1,
      updatedAt: '2026-11-30T11:40:00.000Z',
      personas: [
        {
          id: 'default-homestead',
          did: unlocked.deviceDid,
          label: 'Homestead',
          spaces: [
            {
              spaceId: 'default',
              spaceDid: spaceKey.did,
              role: 'steward',
              kind: 'homestead',
              joinedAt: '2026-11-30T11:40:00.000Z',
            },
          ],
        },
      ],
      devices: [
        {
          did: deviceKey.did,
          label: 'Chrome on Linux',
          kind: 'local',
          addedAt: '2026-11-30T11:40:00.000Z',
          revokedAt: null,
        },
      ],
    };

    // Push revision 1
    const pushed1 = await manifestShim.push(initialManifest, manifestKey, 0);
    expect(pushed1.revision).toBe(1);

    // Pull & decrypt
    const pulled1 = await manifestShim.pull(manifestKey);
    expect(pulled1).not.toBeNull();
    expect(pulled1!.revision).toBe(1);
    expect(pulled1!.manifest).toEqual(initialManifest);

    // Stale expectedRevision must reject with 409 MANIFEST_CONFLICT
    await expect(manifestShim.push(initialManifest, manifestKey, 0)).rejects.toSatisfy(
      (err: unknown) => err instanceof ShimHttpError && err.status === 409 && err.code === 'MANIFEST_CONFLICT',
    );

    // Valid update with expectedRevision=1 succeeds -> revision 2
    const updatedManifest: RootManifest = {
      ...initialManifest,
      updatedAt: '2026-11-30T11:41:00.000Z',
      devices: [
        {
          ...initialManifest.devices[0]!,
          revokedAt: '2026-11-30T11:41:00.000Z',
        },
      ],
    };
    const pushed2 = await manifestShim.push(updatedManifest, manifestKey, 1);
    expect(pushed2.revision).toBe(2);

    const pulled2 = await manifestShim.pull(manifestKey);
    expect(pulled2!.revision).toBe(2);
    expect(pulled2!.manifest.devices[0]?.revokedAt).toBe('2026-11-30T11:41:00.000Z');
  });

  it('supports capability-authorized guest sync, live EphemeralChannel, and per-chat NVMe caps on Dedicated Conversation Spaces', async () => {
    const { baseUrl } = await startTestServer();

    // 1. Business owner signs in and has a primary free storefront Space
    const ownerHttp = new ShimHttpClient({ baseUrl });
    const ownerIdentity = new SovereignIdentityShim({ httpClient: ownerHttp });
    await ownerIdentity.unlock();
    const ownerRelay = new WebSocketRelaySyncShim({ httpClient: ownerHttp });

    const storefrontSpaceKey = generateEd25519KeyPair();
    const storefrontReg = await ownerRelay.registerSpace({
      spaceDid: storefrontSpaceKey.did,
      subdomain: 'chat-host-demo',
      kind: 'homestead',
    });
    expect(storefrontReg.kind).toBe('homestead');
    expect(storefrontReg.subdomain).toMatch(/^chat-host-demo-[a-z]{3}$/);

    // 2. Business spawns a Dedicated Conversation Space (kind='chat', 12 KB cap, no subdomain)
    const chatSpaceKey = generateEd25519KeyPair();
    const ownerSteward = generateEd25519KeyPair();
    const ownerStewardX25519 = generateX25519KeyPair();
    const chatDropbox = generateX25519KeyPair();

    const chatReg = await ownerRelay.registerSpace({
      spaceDid: chatSpaceKey.did,
      kind: 'chat',
      nvmeCapBytes: 12_000,
    });
    expect(chatReg.kind).toBe('chat');
    expect(chatReg.subdomain).toBeNull();
    expect(chatReg.nvmeCapBytes).toBe(12_000);

    // 3. Anonymous storefront guest generates local ephemeral keypair (NO server account!)
    const guestSign = generateEd25519KeyPair();
    const guestX25519 = generateX25519KeyPair();

    // Owner initializes Conversation Space, adds guest as member, rotates Epoch 2, posts welcome message
    const ownerChatStore = new WillowSpaceStore({
      spaceDid: chatSpaceKey.did,
      defaultSigner: ownerSteward,
    });
    const ownerChatClient = await SpaceClient.createSpace({
      store: ownerChatStore,
      spaceKeyPair: chatSpaceKey,
      initialSteward: ownerSteward,
      initialStewardX25519: ownerStewardX25519,
      dropboxKeyPair: chatDropbox,
    });
    await ownerChatClient.authorizeDevice({
      deviceDid: guestSign.did,
      deviceX25519PublicKey: guestX25519.publicKey,
      role: 'member',
      recipients: [{ did: ownerSteward.did, x25519PublicKey: ownerStewardX25519.publicKey }],
    });
    await ownerChatClient.putAppJson(
      'chat',
      'msg-1',
      { sender: 'Business', text: 'Welcome! How can I help?' },
      'private',
    );

    const ownerTransport = await ownerRelay.connect([chatSpaceKey.did]);
    await ownerChatStore.sync(ownerTransport);

    // 4. Owner issues a scoped UCAN capability token and delivers it via blind HPKE chat-invite handoff
    const guestCap = issueCapabilityToken({
      issuer: ownerSteward,
      audienceDid: guestSign.did,
      spaceDid: chatSpaceKey.did,
      caps: [
        { with: 'app:chat', can: 'app/read' },
        { with: 'app:chat', can: 'app/write' },
      ],
      exp: Date.now() + 60_000,
    });

    const replyToken = 'guest-reply-token-e2e-0123456789abcdef';
    const ownerInviteShim = new HttpChatInviteShim({ http: ownerHttp });
    const guestHttp = new ShimHttpClient({ baseUrl });
    const guestInviteShim = new HttpChatInviteShim({ http: guestHttp });

    // Before owner accepts, guest polling returns pending
    expect(
      await guestInviteShim.pollInvite({
        replyToken,
        guestX25519PrivateKey: guestX25519.privateKey,
      }),
    ).toEqual({ status: 'pending' });

    // Owner seals & publishes the invite under replyToken
    const publishedInvite = await ownerInviteShim.publishInvite({
      replyToken,
      spaceDid: chatSpaceKey.did,
      businessName: 'Chat Host Demo',
      capability: guestCap,
      guestX25519PublicKey: guestX25519.publicKey,
      senderDid: ownerSteward.did,
    });
    expect(publishedInvite.ok).toBe(true);

    // Guest polls and HPKE-decrypts the invite locally
    const polledInvite = await guestInviteShim.pollInvite({
      replyToken,
      guestX25519PrivateKey: guestX25519.privateKey,
    });
    expect(polledInvite.status).toBe('ready');
    if (polledInvite.status !== 'ready') throw new Error('Expected ready invite');
    expect(polledInvite.invite.spaceDid).toBe(chatSpaceKey.did);
    expect(polledInvite.invite.businessName).toBe('Chat Host Demo');

    // 5. Anonymous guest connects with zero bearer token via connectWithCapability
    const guestRelay = new WebSocketRelaySyncShim({ httpClient: guestHttp });
    const guestTransport = await guestRelay.connectWithCapability({
      spaceDid: polledInvite.invite.spaceDid,
      capability: polledInvite.invite.capability,
      actor: guestSign,
    });

    const guestStore = new WillowSpaceStore({
      spaceDid: chatSpaceKey.did,
      defaultSigner: guestSign,
    });
    await guestStore.sync(guestTransport);

    const guestClient = new SpaceClient({
      store: guestStore,
      actor: guestSign,
      actorX25519: guestX25519,
    });

    // Guest decrypts owner's welcome message and replies
    const welcome = await guestClient.getAppJson<{ sender: string; text: string }>(
      'chat',
      'msg-1',
      'private',
    );
    expect(welcome).toEqual({ sender: 'Business', text: 'Welcome! How can I help?' });

    await guestClient.putAppJson(
      'chat',
      'msg-2',
      { sender: 'Guest', text: 'Do you have slots tomorrow at 3pm?' },
      'private',
    );
    await guestStore.sync(guestTransport);

    // Owner receives guest's encrypted reply
    await ownerChatStore.sync(ownerTransport);
    const reply = await ownerChatClient.getAppJson<{ sender: string; text: string }>(
      'chat',
      'msg-2',
      'private',
    );
    expect(reply).toEqual({ sender: 'Guest', text: 'Do you have slots tomorrow at 3pm?' });

    // 6. Live EphemeralChannel typing indicator from Guest -> Owner (zero disk usage)
    const ownerEphemeral = ownerRelay.createEphemeralChannel(chatSpaceKey.did);
    const guestEphemeral = guestRelay.createEphemeralChannel(chatSpaceKey.did);

    const receivedTyping = new Promise<{ payload: string; peerDid?: string }>((resolve) => {
      const unsub = ownerEphemeral.subscribe('typing', (bytes, peerDid) => {
        unsub();
        resolve({ payload: bytesToUtf8(bytes), peerDid });
      });
    });

    await guestEphemeral.publish('typing', utf8ToBytes(JSON.stringify({ typing: true })));
    const typingEvent = await receivedTyping;
    expect(typingEvent.peerDid).toBe(guestSign.did);
    expect(JSON.parse(typingEvent.payload)).toEqual({ typing: true });

    // 7. Per-chat NVMe cap (12 KB) blocks oversized guest writes
    await guestClient.putAppJson('chat', 'msg-huge', { blob: 'x'.repeat(20_000) }, 'private');
    await expect(guestStore.sync(guestTransport)).rejects.toThrow(QuotaExceededError);

    await guestRelay.disconnect();

    // 8. Expired capability must be rejected
    const expiredCap = issueCapabilityToken({
      issuer: ownerSteward,
      audienceDid: guestSign.did,
      spaceDid: chatSpaceKey.did,
      caps: [{ with: 'app:chat', can: 'app/read' }],
      exp: Date.now() - 10_000,
    });
    await expect(
      guestRelay.connectWithCapability({
        spaceDid: chatSpaceKey.did,
        capability: expiredCap,
        actor: guestSign,
      }),
    ).rejects.toThrow(/expired/i);

    // 9. Read-only capability rejects sync_push with FORBIDDEN_WRITE
    const readOnlyCap = issueCapabilityToken({
      issuer: ownerSteward,
      audienceDid: guestSign.did,
      spaceDid: chatSpaceKey.did,
      caps: [{ with: 'app:chat', can: 'app/read' }],
      exp: Date.now() + 60_000,
    });
    const roTransport = await guestRelay.connectWithCapability({
      spaceDid: chatSpaceKey.did,
      capability: readOnlyCap,
      actor: guestSign,
    });
    const roStore = new WillowSpaceStore({ spaceDid: chatSpaceKey.did, defaultSigner: guestSign });
    await roStore.put('/apps/chat/unauth', utf8ToBytes('{}'), { authorDid: guestSign.did });
    await expect(roStore.sync(roTransport)).rejects.toThrow(/FORBIDDEN_WRITE/);
    await guestRelay.disconnect();

    // 10. Revoking guest_did rejects future auth_cap connections
    await ownerChatClient.revokeDevice({
      targetDid: guestSign.did,
      reason: 'chat-closed',
      remainingRecipients: [
        { did: ownerSteward.did, x25519PublicKey: ownerStewardX25519.publicKey },
      ],
    });
    await ownerChatStore.sync(ownerTransport);
    await ownerRelay.disconnect();

    await expect(
      guestRelay.connectWithCapability({
        spaceDid: chatSpaceKey.did,
        capability: guestCap,
        actor: guestSign,
      }),
    ).rejects.toThrow(/revoked/i);
  });

  it('enforces path-scoped UCAN app delegation, rejects out-of-scope writes, and revokes connected apps (Stage 7)', async () => {
    const { baseUrl } = await startTestServer({ botMode: 'none' });

    const ownerSteward = generateEd25519KeyPair();
    const ownerStewardX25519 = generateX25519KeyPair();
    const spaceKey = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();

    const ownerHttp = new ShimHttpClient({ baseUrl });
    const identity = new SovereignIdentityShim({ httpClient: ownerHttp });
    await identity.unlock();

    const ownerRelay = new WebSocketRelaySyncShim({ httpClient: ownerHttp });
    await ownerRelay.registerSpace({ spaceDid: spaceKey.did });

    const ownerStore = new WillowSpaceStore({
      spaceDid: spaceKey.did,
      defaultSigner: ownerSteward,
    });
    const ownerClient = await SpaceClient.createSpace({
      store: ownerStore,
      spaceKeyPair: spaceKey,
      initialSteward: ownerSteward,
      initialStewardX25519: ownerStewardX25519,
      dropboxKeyPair: dropboxKey,
    });

    // External subdomain app generates its own isolated keypair
    const appSign = generateEd25519KeyPair();
    const appX25519 = generateX25519KeyPair();

    await ownerClient.addMember({
      targetDid: appSign.did,
      targetX25519PublicKey: appX25519.publicKey,
      role: 'member',
      kind: 'app',
      allowedApps: ['tasks'],
      appLabel: 'Shared Tasks',
      appOrigin: 'https://tasks.molpub.online',
      recipients: [{ did: ownerSteward.did, x25519PublicKey: ownerStewardX25519.publicKey }],
    });

    // Seed an out-of-scope record and delete it (leaving a 0-byte tombstone) to ensure
    // re-echoed historical tombstones don't trip scoped UCAN path enforcement.
    await ownerStore.put('/apps/contact/msg-deleted', utf8ToBytes('{"hi":1}'), {
      authorDid: ownerSteward.did,
    });
    await ownerStore.delete('/apps/contact/msg-deleted');

    const ownerTransport = await ownerRelay.connect([spaceKey.did]);
    await ownerStore.sync(ownerTransport);

    // Mint scoped UCAN limited strictly to app:tasks
    const appCap = issueCapabilityToken({
      issuer: ownerSteward,
      audienceDid: appSign.did,
      spaceDid: spaceKey.did,
      caps: [
        { with: 'app:tasks', can: 'app/read' },
        { with: 'app:tasks', can: 'app/write' },
      ],
      exp: Date.now() + 5 * 60 * 1000,
    });

    // External app connects with zero account cookie/bearer token
    const appHttp = new ShimHttpClient({ baseUrl });
    const appRelay = new WebSocketRelaySyncShim({ httpClient: appHttp });
    const appTransport = await appRelay.connectWithCapability({
      spaceDid: spaceKey.did,
      capability: appCap,
      actor: appSign,
    });

    const appStore = new WillowSpaceStore({ spaceDid: spaceKey.did, defaultSigner: appSign });
    const appClient = new SpaceClient({
      store: appStore,
      actor: appSign,
      actorX25519: appX25519,
    });
    await appStore.sync(appTransport);

    // 1. Authorized write inside /apps/tasks succeeds and owner can decrypt it
    await appClient.putAppJson('tasks', 'task-1', { title: 'Ship Stage 7', done: false }, 'private');
    await appStore.sync(appTransport);

    await ownerStore.sync(ownerTransport);
    const readByOwner = await ownerClient.getAppJson<{ title: string; done: boolean }>(
      'tasks',
      'task-1',
      'private',
    );
    expect(readByOwner).toEqual({ title: 'Ship Stage 7', done: false });

    // 2. Out-of-scope write to /apps/inbox is REJECTED by server UCAN path enforcement
    await appStore.put('/apps/inbox/hijack', utf8ToBytes('{"evil":true}'), {
      authorDid: appSign.did,
    });
    await expect(appStore.sync(appTransport)).rejects.toThrow(/UNAUTHORIZED_WRITER/);
    await appRelay.disconnect();

    // 3. Revoking the connected app in /_meta/control immediately blocks future auth_cap
    await ownerClient.revokeMember({
      targetDid: appSign.did,
      reason: 'app-revoked',
      remainingRecipients: [{ did: ownerSteward.did, x25519PublicKey: ownerStewardX25519.publicKey }],
    });
    await ownerStore.sync(ownerTransport);
    await ownerRelay.disconnect();

    await expect(
      appRelay.connectWithCapability({
        spaceDid: spaceKey.did,
        capability: appCap,
        actor: appSign,
      }),
    ).rejects.toThrow(/revoked/i);
  });
});
