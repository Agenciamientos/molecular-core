import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { AppointmentsApp } from '@molecular/app-appointments';
import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  toBase64Url,
} from '@molecular/protocol';
import {
  MemorySeedStorage,
  ShimHttpClient,
  SovereignIdentityShim,
  WebSocketRelaySyncShim,
} from '@molecular/shims';
import { afterEach, describe, expect, it } from 'vitest';

import {
  createMolecularServer,
  type CustomDomainDnsResolver,
  type MolecularServerInstance,
  normalizeAndValidateCustomDomain,
  verifyCustomDomainDns,
} from '../src/index.js';

function createMockDnsResolver(records: {
  cname?: Record<string, string[]>;
  txt?: Record<string, string[][]>;
  a?: Record<string, string[]>;
  aaaa?: Record<string, string[]>;
}): CustomDomainDnsResolver {
  const norm = (h: string) => h.trim().toLowerCase().replace(/\.+$/, '');
  return {
    async resolveCname(hostname: string) {
      const hit = records.cname?.[norm(hostname)];
      if (!hit) throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
      return hit;
    },
    async resolveTxt(hostname: string) {
      const hit = records.txt?.[norm(hostname)];
      if (!hit) throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
      return hit;
    },
    async resolve4(hostname: string) {
      const hit = records.a?.[norm(hostname)];
      if (!hit) throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
      return hit;
    },
    async resolve6(hostname: string) {
      const hit = records.aaaa?.[norm(hostname)];
      if (!hit) throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
      return hit;
    },
  };
}

describe('Custom CNAME domain validation & DNS verification', () => {
  const domainCfg = {
    coreDomain: 'app.molpub.online',
    storefrontDomain: 'sites.molpub.online',
    cnameTarget: 'sites.molpub.online',
  };

  it('normalizes valid domains and rejects IP literals, local TLDs, and platform domains', () => {
    expect(normalizeAndValidateCustomDomain('WWW.Agenciamientos.ORG.', domainCfg)).toEqual({
      ok: true,
      domain: 'www.agenciamientos.org',
    });
    expect(normalizeAndValidateCustomDomain('agenciamientos.org', domainCfg)).toEqual({
      ok: true,
      domain: 'agenciamientos.org',
    });

    expect(normalizeAndValidateCustomDomain('127.0.0.1', domainCfg).ok).toBe(false);
    expect(normalizeAndValidateCustomDomain('mybiz.localhost', domainCfg).ok).toBe(false);
    expect(normalizeAndValidateCustomDomain('mybiz.local', domainCfg).ok).toBe(false);
    expect(normalizeAndValidateCustomDomain('molpub.online', domainCfg).ok).toBe(false);
    expect(normalizeAndValidateCustomDomain('app.molpub.online', domainCfg).ok).toBe(false);
    expect(normalizeAndValidateCustomDomain('foo.sites.molpub.online', domainCfg).ok).toBe(false);
  });

  it('enforces Option A: requires TXT ownership record plus CNAME or apex IP match', async () => {
    // Missing TXT fails even if CNAME is present
    const noTxt = createMockDnsResolver({
      cname: { 'www.mybiz.org': ['sites.molpub.online'] },
    });
    const r1 = await verifyCustomDomainDns('www.mybiz.org', 'tok123', 'sites.molpub.online', noTxt);
    expect(r1.verified).toBe(false);
    expect(r1.error).toContain('_molecular-verify.www.mybiz.org');

    // Valid TXT + CNAME succeeds
    const validCname = createMockDnsResolver({
      txt: { '_molecular-verify.www.mybiz.org': [['mol-verify=tok123']] },
      cname: { 'www.mybiz.org': ['sites.molpub.online.'] },
    });
    const r2 = await verifyCustomDomainDns(
      'www.mybiz.org',
      'tok123',
      'sites.molpub.online',
      validCname,
    );
    expect(r2).toEqual({ verified: true, routingMethod: 'cname' });

    // Valid TXT + apex A/AAAA IP match succeeds
    const validApex = createMockDnsResolver({
      txt: { '_molecular-verify.mybiz.org': [['mol-verify=', 'tok123']] },
      a: {
        'mybiz.org': ['203.0.113.10'],
        'sites.molpub.online': ['203.0.113.10'],
      },
    });
    const r3 = await verifyCustomDomainDns(
      'mybiz.org',
      'tok123',
      'sites.molpub.online',
      validApex,
    );
    expect(r3).toEqual({ verified: true, routingMethod: 'ip-match' });

    // Valid TXT + unrelated extra IP fails
    const mixedIps = createMockDnsResolver({
      txt: { '_molecular-verify.mybiz.org': [['mol-verify=tok123']] },
      a: {
        'mybiz.org': ['203.0.113.10', '198.51.100.99'],
        'sites.molpub.online': ['203.0.113.10'],
      },
    });
    const r4 = await verifyCustomDomainDns(
      'mybiz.org',
      'tok123',
      'sites.molpub.online',
      mixedIps,
    );
    expect(r4.verified).toBe(false);
  });
});

describe('Automated custom domain E2E lifecycle & Caddy On-Demand TLS gate', () => {
  const tempDirs: string[] = [];
  const servers: MolecularServerInstance[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.close();
    }
    while (tempDirs.length > 0) {
      await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  async function setupOwner(baseUrl: string, subdomain: string) {
    const httpClient = new ShimHttpClient({ baseUrl });
    const seedStorage = new MemorySeedStorage();
    const identity = new SovereignIdentityShim({ httpClient, seedStorage });
    await identity.unlock({ createIfMissing: true });
    const relay = new WebSocketRelaySyncShim({ httpClient });
    const spaceKey = generateEd25519KeyPair();
    const dropboxKey = generateX25519KeyPair();
    const reg = await relay.registerSpace({ spaceDid: spaceKey.did, subdomain });
    return { httpClient, relay, spaceKey, dropboxKey, reg };
  }

  it('gates custom domains to Pro, verifies DNS, enables Caddy tls-ask & storefront SSR, and enforces downgrade', async () => {
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-custom-domain-'));
    tempDirs.push(dataDir);

    const dnsRecords: {
      cname: Record<string, string[]>;
      txt: Record<string, string[][]>;
      a: Record<string, string[]>;
      aaaa: Record<string, string[]>;
    } = {
      cname: {},
      txt: {},
      a: {},
      aaaa: {},
    };

    const server = await createMolecularServer({
      config: {
        dataDir,
        port: 0,
        host: '127.0.0.1',
        coreDomain: 'app.molpub.test',
        storefrontDomain: 'sites.molpub.test',
        cnameTarget: 'sites.molpub.test',
        allowDevHostHeader: true,
        botChallenge: { mode: 'none', powDifficulty: 10 },
      },
      dnsResolver: createMockDnsResolver(dnsRecords),
    });
    servers.push(server);
    const baseUrl = await server.start();

    const owner = await setupOwner(baseUrl, 'studio-pro');

    // 1. Free plan rejected
    await expect(owner.relay.setCustomDomain(owner.spaceKey.did, 'www.studiopro.org')).rejects.toThrow(
      /Pro plan/i,
    );

    // 2. Starter plan also rejected (Pro-only)
    server.controlDb.updateAccountLimits(owner.reg.accountId, {
      planTier: 'starter',
    });
    await expect(owner.relay.setCustomDomain(owner.spaceKey.did, 'www.studiopro.org')).rejects.toThrow(
      /Pro plan/i,
    );

    // 3. Upgrade to Pro -> setCustomDomain succeeds in pending state
    server.controlDb.updateAccountLimits(owner.reg.accountId, {
      planTier: 'pro',
    });

    // Publish site.json to the Space via WS sync
    const store = new WillowSpaceStore({
      spaceDid: owner.spaceKey.did,
      defaultSigner: owner.spaceKey,
    });
    const client = await SpaceClient.createSpace({
      store,
      spaceKeyPair: owner.spaceKey,
      initialSteward: owner.spaceKey,
      initialStewardX25519: owner.dropboxKey,
      dropboxKeyPair: owner.dropboxKey,
    });
    const appointments = new AppointmentsApp(client);
    await appointments.saveStorefront({
      version: 1,
      spaceDid: owner.spaceKey.did,
      templateId: 'appointments-v1',
      dropboxPubKey: toBase64Url(owner.dropboxKey.publicKey),
      profile: {
        name: 'Studio Pro Custom Domain',
        tagline: 'Live on custom CNAME',
        locale: 'en',
        timezone: 'UTC',
      },
      services: [],
      openingHours: [],
      busySlots: [],
      contactEnabled: true,
      updatedAt: new Date().toISOString(),
    });
    const transport = await owner.relay.connect([owner.spaceKey.did]);
    await store.sync(transport);
    await transport.close();

    const pending = await owner.relay.setCustomDomain(owner.spaceKey.did, 'www.studiopro.org');
    expect(pending.verified).toBe(false);
    expect(pending.space.customDomain).toBe('www.studiopro.org');
    expect(pending.space.customDomainStatus).toBe('pending');
    expect(pending.dns).not.toBeNull();
    expect(pending.dns!.cnameTarget).toBe('sites.molpub.test');
    expect(pending.dns!.txtRecordHost).toBe('_molecular-verify.www.studiopro.org');

    // Unverified custom domain is NOT served and NOT approved by Caddy tls-ask
    const askPending = await server.app.inject({
      method: 'GET',
      url: '/internal/caddy/tls-ask?domain=www.studiopro.org',
    });
    expect(askPending.statusCode).toBe(403);

    const storefrontPending = await server.app.inject({
      method: 'GET',
      url: '/site.json',
      headers: { 'x-molecular-host': 'www.studiopro.org' },
    });
    expect(storefrontPending.statusCode).toBe(404);

    // 4. Verify before DNS is configured -> failed with error
    const failed = await owner.relay.verifyCustomDomain(owner.spaceKey.did);
    expect(failed.verified).toBe(false);
    expect(failed.space.customDomainStatus).toBe('failed');
    expect(failed.error).toContain('_molecular-verify.www.studiopro.org');

    // 5. Configure TXT + CNAME records -> verification succeeds
    dnsRecords.txt[pending.dns!.txtRecordHost] = [[pending.dns!.txtRecordValue]];
    dnsRecords.cname['www.studiopro.org'] = ['sites.molpub.test'];

    const verified = await owner.relay.verifyCustomDomain(owner.spaceKey.did);
    expect(verified.verified).toBe(true);
    expect(verified.space.customDomainStatus).toBe('verified');
    expect(verified.space.customDomainVerifiedAt).toBeTruthy();

    // Caddy tls-ask approves verified custom domain on loopback
    const askVerified = await server.app.inject({
      method: 'GET',
      url: '/internal/caddy/tls-ask?domain=www.studiopro.org',
    });
    expect(askVerified.statusCode).toBe(200);
    expect(askVerified.json()).toEqual({ allowed: true });

    // Caddy tls-ask rejects proxied requests carrying X-Forwarded-For
    const askForwarded = await server.app.inject({
      method: 'GET',
      url: '/internal/caddy/tls-ask?domain=www.studiopro.org',
      headers: { 'x-forwarded-for': '203.0.113.5' },
    });
    expect(askForwarded.statusCode).toBe(403);

    // Public discovery serves validated site.json on the verified custom domain
    const storefrontOk = await server.app.inject({
      method: 'GET',
      url: '/site.json',
      headers: { 'x-molecular-host': 'www.studiopro.org' },
    });
    expect(storefrontOk.statusCode).toBe(200);
    expect(storefrontOk.body).toContain('Studio Pro Custom Domain');

    // 6. Another Pro account cannot steal the domain
    const other = await setupOwner(baseUrl, 'other-pro');
    server.controlDb.updateAccountLimits(other.reg.accountId, {
      planTier: 'pro',
    });
    await expect(
      other.relay.setCustomDomain(other.spaceKey.did, 'www.studiopro.org'),
    ).rejects.toThrow(/already connected/i);

    // 7. Downgrade from Pro to Starter immediately disables Caddy tls-ask and site.json discovery
    server.controlDb.updateAccountLimits(owner.reg.accountId, {
      planTier: 'starter',
    });
    const askDowngraded = await server.app.inject({
      method: 'GET',
      url: '/internal/caddy/tls-ask?domain=www.studiopro.org',
    });
    expect(askDowngraded.statusCode).toBe(403);

    const storefrontDowngraded = await server.app.inject({
      method: 'GET',
      url: '/site.json',
      headers: { 'x-molecular-host': 'www.studiopro.org' },
    });
    expect(storefrontDowngraded.statusCode).toBe(404);

    // 8. Owner can still remove the custom domain even after downgrade
    const cleared = await owner.relay.removeCustomDomain(owner.spaceKey.did);
    expect(cleared.customDomain).toBeNull();
    expect(cleared.customDomainStatus).toBeNull();

    // 9. Control-plane verified custom domain override works on Pro account
    server.controlDb.updateAccountLimits(owner.reg.accountId, {
      planTier: 'pro',
    });
    const updatedSpace = server.controlDb.setSpaceCustomDomainAdmin({
      spaceDid: owner.spaceKey.did,
      domain: 'agenciamientos.org',
      verified: true,
    });
    expect(updatedSpace.custom_domain).toBe('agenciamientos.org');
    expect(updatedSpace.custom_domain_status).toBe('verified');

    const askAdmin = await server.app.inject({
      method: 'GET',
      url: '/internal/caddy/tls-ask?domain=agenciamientos.org',
    });
    expect(askAdmin.statusCode).toBe(200);

    // 10. Stage 17a: Group Spaces can claim handles, attach Pro custom domains, and expose public metadata via GET /api/v1/spaces/:spaceDid
    const groupSpaceKey = generateEd25519KeyPair();
    const createdGroup = await owner.relay.registerSpace({
      spaceDid: groupSpaceKey.did,
      kind: 'group',
      subdomain: 'collective-site',
    });
    expect(createdGroup.kind).toBe('group');
    expect(createdGroup.subdomain).toBe('collective-site');

    const groupDomain = await owner.relay.setCustomDomain(
      groupSpaceKey.did,
      'www.collective-site.org',
    );
    expect(groupDomain.space.customDomain).toBe('www.collective-site.org');
    expect(groupDomain.space.customDomainStatus).toBe('pending');

    // Non-owner collaborator receives only public routing metadata (no accountId/DNS token)
    const collaboratorLookup = await other.relay.getSpaceInfo(groupSpaceKey.did);
    expect(collaboratorLookup.spaceDid).toBe(groupSpaceKey.did);
    expect(collaboratorLookup.subdomain).toBe('collective-site');
    expect(collaboratorLookup.customDomain).toBe('www.collective-site.org');
    expect('accountId' in collaboratorLookup).toBe(false);

    // Chat Spaces still cannot claim handles or attach custom domains
    const chatSpaceKey = generateEd25519KeyPair();
    const createdChat = await owner.relay.registerSpace({
      spaceDid: chatSpaceKey.did,
      kind: 'chat',
      subdomain: 'ignored-chat-handle',
    });
    expect(createdChat.subdomain).toBeNull();
    await expect(owner.relay.claimHandle(chatSpaceKey.did, 'chat-handle')).rejects.toThrow(
      /conversation Spaces/i,
    );
    await expect(
      owner.relay.setCustomDomain(chatSpaceKey.did, 'chat.example.org'),
    ).rejects.toThrow(/conversation Spaces/i);

    // 11. Owner can delete a Group Space (freeing its handle & custom domain), but cannot delete their Personal Space
    await expect(owner.relay.deleteSpace(owner.spaceKey.did)).rejects.toThrow(
      /Personal Space cannot be deleted/i,
    );
    const deletedGroup = await owner.relay.deleteSpace(groupSpaceKey.did);
    expect(deletedGroup.deleted).toBe(true);
    expect(deletedGroup.spaceDid).toBe(groupSpaceKey.did);
    await expect(owner.relay.getSpaceInfo(groupSpaceKey.did)).rejects.toThrow(/Space not found/i);
  });
});
