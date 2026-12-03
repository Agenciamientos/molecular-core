import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { AppointmentsApp, BOOKING_REQUEST_SCHEMA_URI } from '@molecular/app-appointments';
import { SpaceClient, WillowSpaceStore } from '@molecular/core';
import {
  generateEd25519KeyPair,
  generateX25519KeyPair,
  type SiteDocument,
  toBase64Url,
  verifyHandleLeaseReceipt,
} from '@molecular/protocol';
import {
  ShimHttpClient,
  ShimHttpError,
  SovereignIdentityShim,
  WebSocketRelaySyncShim,
} from '@molecular/shims';
import { afterEach, describe, expect, it } from 'vitest';

import { type AdminService, createAdminPlugin, runAdminCli } from '../src/admin/index.js';
import {
  createMolecularServer,
  type MolecularServerInstance,
} from '../src/index.js';
import { createStorefrontPlugin } from '../src/storefront/index.js';

const MS_PER_DAY = 24 * 60 * 60 * 1000;
const ADMIN_TOKEN = 'handle-registry-test-admin-token-32chars';

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    if (fn) {
      await fn();
    }
  }
});

async function startClockedServer(getNow: () => number): Promise<{
  server: MolecularServerInstance;
  adminService: AdminService;
  baseUrl: string;
  adminUrl: string;
}> {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-handles-'));
  const admin = createAdminPlugin();
  const server = await createMolecularServer({
    config: {
      host: '127.0.0.1',
      port: 0,
      coreDomain: 'app.localhost',
      storefrontDomain: 'sites.localhost',
      dataDir,
      vaultKek: crypto.randomBytes(32),
      allowDevHostHeader: true,
      enableDevHelpers: true,
      handleReservationDays: 30,
      abuseContactEmail: 'abuse@molpub.online',
      botChallenge: { mode: 'none', powDifficulty: 1 },
      admin: {
        host: '127.0.0.1',
        port: 0,
        token: ADMIN_TOKEN,
        sessionTtlSeconds: 3600,
      },
    },
    now: getNow,
    plugins: [createStorefrontPlugin(), admin.plugin],
  });

  const baseUrl = await server.start();
  const adminUrl = admin.adminAddress!;
  cleanups.push(async () => {
    await server.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  });
  return { server, adminService: admin.adminService!, baseUrl, adminUrl };
}

async function createPublishedSpace(baseUrl: string, name: string) {
  const httpClient = new ShimHttpClient({ baseUrl });
  const identity = new SovereignIdentityShim({ httpClient });
  await identity.unlock();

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

  const appointments = new AppointmentsApp(client);
  const site: SiteDocument = {
    version: 1,
    spaceDid: spaceKey.did,
    dropboxPubKey: toBase64Url(dropboxKey.publicKey),
    profile: {
      name,
      locale: 'en-US',
      timezone: 'UTC',
    },
    services: [
      {
        id: 'svc-1',
        name: 'Consultation',
        durationMinutes: 30,
      },
    ],
    openingHours: [{ dayOfWeek: ['Mon', 'Tue', 'Wed'], opens: '09:00', closes: '17:00' }],
    busySlots: [],
    contactEnabled: true,
  };
  await appointments.saveStorefront(site);

  const relay = new WebSocketRelaySyncShim({ httpClient });
  return { httpClient, identity, spaceKey, store, relay };
}

describe('Handle Registry: 30-Day Reservations, Vanity Claims, 301 Aliases & Signed Proofs', () => {
  it('reserves clean vanity handles for 30 days on Free signup, blocks squatting, enforces paid claim, preserves 301 alias, and verifies Ed25519 lease receipts', async () => {
    let clockMs = Date.parse('2026-11-30T12:00:00.000Z');
    const { server, adminService, baseUrl } = await startClockedServer(() => clockMs);

    // 0. Discover registry public signing key
    const regDiscoveryRes = await fetch(`${baseUrl}/.well-known/molecular-registry.json`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
    });
    expect(regDiscoveryRes.status).toBe(200);
    const registryMeta = (await regDiscoveryRes.json()) as {
      version: number;
      domain: string;
      issuerDid: string;
    };
    expect(registryMeta.version).toBe(1);
    expect(registryMeta.domain).toBe('sites.localhost');
    expect(registryMeta.issuerDid).toBe(server.handleRegistrySigner.issuerDid);

    // 1. Alice (Free) registers "cedar" -> gets pathed "cedar-xyz" + 30-day soft hold on "cedar"
    const alice = await createPublishedSpace(baseUrl, 'Cedar Studio');
    const aliceReg = await alice.relay.registerSpace({
      spaceDid: alice.spaceKey.did,
      subdomain: 'cedar',
    });
    expect(aliceReg.subdomain).toMatch(/^cedar-[a-z]{3}$/);
    const aliceFreeHandle = aliceReg.subdomain!;
    expect(aliceReg.reservedHandle).toEqual({
      handle: 'cedar',
      expiresAt: new Date(clockMs + 30 * MS_PER_DAY).toISOString(),
    });
    expect(aliceReg.handleLease).toBeTruthy();
    expect(
      verifyHandleLeaseReceipt(aliceReg.handleLease, {
        expectedIssuerDid: registryMeta.issuerDid,
        nowMs: clockMs,
      }),
    ).toBe(true);
    expect(aliceReg.handleLease?.payload.kind).toBe('pathed_free');
    expect(aliceReg.handleLease?.payload.handle).toBe(aliceFreeHandle);

    // Sync Alice's site.json
    const tAlice = await alice.relay.connect([alice.spaceKey.did]);
    await alice.store.sync(tAlice);
    await alice.relay.disconnect();

    // 2. Anti-squatting guard: Alice's 2nd free space does NOT reserve a second vanity handle,
    // and Free tier caps active Spaces at 3 (4th fails with 403 SPACE_LIMIT_REACHED)
    const aliceSpace2 = generateEd25519KeyPair();
    const aliceReg2 = await alice.relay.registerSpace({
      spaceDid: aliceSpace2.did,
      subdomain: 'oak',
    });
    expect(aliceReg2.subdomain).toMatch(/^oak-[a-z]{3}$/);
    expect(aliceReg2.reservedHandle).toBeNull();

    const aliceSpace3 = generateEd25519KeyPair();
    await alice.relay.registerSpace({ spaceDid: aliceSpace3.did });
    const aliceSpace4 = generateEd25519KeyPair();
    await expect(
      alice.relay.registerSpace({ spaceDid: aliceSpace4.did }),
    ).rejects.toMatchObject({
      status: 403,
      code: 'SPACE_LIMIT_REACHED',
    } satisfies Partial<ShimHttpError>);

    // 3. Public handle resolver & pathed handle-proof endpoint expose signed reservation proof
    const resolveCedar = await fetch(`${baseUrl}/api/v1/handles/cedar`);
    expect(resolveCedar.status).toBe(200);
    const cedarInfo = (await resolveCedar.json()) as {
      available: boolean;
      status: string;
      kind: string;
      receipt: unknown;
    };
    expect(cedarInfo.available).toBe(false);
    expect(cedarInfo.status).toBe('reserved');
    expect(cedarInfo.kind).toBe('vanity_subdomain');
    expect(
      verifyHandleLeaseReceipt(cedarInfo.receipt, {
        expectedIssuerDid: registryMeta.issuerDid,
        nowMs: clockMs,
      }),
    ).toBe(true);

    const freeProofRes = await fetch(`${baseUrl}/@${aliceFreeHandle}/handle-proof.json`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
    });
    expect(freeProofRes.status).toBe(200);
    const freeProof = (await freeProofRes.json()) as {
      receipt: unknown;
      reservedVanityReceipt: unknown;
    };
    expect(
      verifyHandleLeaseReceipt(freeProof.receipt, { expectedIssuerDid: registryMeta.issuerDid }),
    ).toBe(true);
    expect(
      verifyHandleLeaseReceipt(freeProof.reservedVanityReceipt, {
        expectedIssuerDid: registryMeta.issuerDid,
        nowMs: clockMs,
      }),
    ).toBe(true);

    // 4. Bob (Paid Starter) cannot steal "cedar" during Alice's 30-day reservation
    const bob = await createPublishedSpace(baseUrl, 'Bob Copycat');
    adminService.updateAccountPlan(bob.identity.getAccountId()!, {
      planTier: 'starter',
      reason: 'test-paid-bob',
      actor: 'test',
    });

    await expect(
      bob.relay.registerSpace({ spaceDid: bob.spaceKey.did, subdomain: 'cedar' }),
    ).rejects.toMatchObject({
      status: 409,
      code: 'HANDLE_RESERVED',
    } satisfies Partial<ShimHttpError>);

    // 5. Alice cannot claim "cedar" while still on Free tier
    await expect(alice.relay.claimHandle(alice.spaceKey.did, 'cedar')).rejects.toMatchObject({
      status: 403,
      code: 'PAID_PLAN_REQUIRED',
    } satisfies Partial<ShimHttpError>);

    // 6. Upgrade Alice to Starter -> claims "cedar" vanity subdomain cleanly
    adminService.updateAccountPlan(alice.identity.getAccountId()!, {
      planTier: 'starter',
      reason: 'test-paid-alice',
      actor: 'test',
    });

    const claimed = await alice.relay.claimHandle(alice.spaceKey.did, 'cedar');
    expect(claimed.subdomain).toBe('cedar');
    expect(claimed.reservedHandle).toBeNull();
    expect(claimed.handleLease?.payload.kind).toBe('vanity_subdomain');
    expect(claimed.handleLease?.payload.status).toBe('active');
    expect(
      verifyHandleLeaseReceipt(claimed.handleLease, {
        expectedIssuerDid: registryMeta.issuerDid,
      }),
    ).toBe(true);

    // 7. New dedicated subdomain serves site + OpenGraph + abuse report link + signed proof; old free handle 301-redirects
    const liveSubdomainRes = await fetch(`${baseUrl}/`, {
      headers: { 'x-molecular-host': 'cedar.sites.localhost' },
    });
    expect(liveSubdomainRes.status).toBe(200);
    const liveHtml = await liveSubdomainRes.text();
    expect(liveHtml).toContain('Cedar Studio');
    expect(liveHtml).toContain('property="og:title" content="Cedar Studio"');
    expect(liveHtml).toContain('property="og:url" content="http://cedar.sites.localhost/"');
    expect(liveHtml).toContain('name="twitter:card"');
    expect(liveHtml).toContain('mailto:abuse@molpub.online');

    const paidProofRes = await fetch(`${baseUrl}/.well-known/handle-proof.json`, {
      headers: { 'x-molecular-host': 'cedar.sites.localhost' },
    });
    expect(paidProofRes.status).toBe(200);
    expect(
      verifyHandleLeaseReceipt(await paidProofRes.json(), {
        expectedIssuerDid: registryMeta.issuerDid,
      }),
    ).toBe(true);

    const oldAliasHome = await fetch(`${baseUrl}/@${aliceFreeHandle}`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
      redirect: 'manual',
    });
    expect(oldAliasHome.status).toBe(301);
    expect(oldAliasHome.headers.get('location')).toBe('http://cedar.sites.localhost/');

    const oldAliasPosts = await fetch(`${baseUrl}/@${aliceFreeHandle}/posts`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
      redirect: 'manual',
    });
    expect(oldAliasPosts.status).toBe(301);
    expect(oldAliasPosts.headers.get('location')).toBe('http://cedar.sites.localhost/posts');

    const oldAliasProof = await fetch(`${baseUrl}/@${aliceFreeHandle}/handle-proof.json`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
      redirect: 'manual',
    });
    expect(oldAliasProof.status).toBe(301);
    expect(oldAliasProof.headers.get('location')).toBe(
      'http://cedar.sites.localhost/.well-known/handle-proof.json',
    );
  });

  it('releases expired 30-day reservations to the open paid market and supports admin CLI spaces set-handle', async () => {
    let clockMs = Date.parse('2026-11-30T12:00:00.000Z');
    const { server, adminService, baseUrl, adminUrl } = await startClockedServer(() => clockMs);

    // Carol (Free) reserves "mesa"
    const carol = await createPublishedSpace(baseUrl, 'Mesa Cafe');
    const carolReg = await carol.relay.registerSpace({
      spaceDid: carol.spaceKey.did,
      subdomain: 'mesa',
    });
    expect(carolReg.reservedHandle?.handle).toBe('mesa');

    // Advance clock 31 days past the 30-day hold
    clockMs += 31 * MS_PER_DAY;
    const swept = server.controlDb.sweepExpired(new Date(clockMs).toISOString());
    expect(swept.handleLeases).toBeGreaterThanOrEqual(1);

    // Public resolver now marks "mesa" available again
    const availRes = await fetch(`${baseUrl}/api/v1/handles/mesa`);
    expect(availRes.status).toBe(200);
    expect((await availRes.json()) as { available: boolean; status: string }).toMatchObject({
      available: true,
      status: 'available',
    });

    // Dave (Paid Starter) claims "mesa" after expiry
    const dave = await createPublishedSpace(baseUrl, 'Mesa Pro Studio');
    adminService.updateAccountPlan(dave.identity.getAccountId()!, {
      planTier: 'starter',
      reason: 'test-paid-dave',
      actor: 'test',
    });

    const daveReg = await dave.relay.registerSpace({
      spaceDid: dave.spaceKey.did,
      subdomain: 'mesa',
    });
    expect(daveReg.subdomain).toBe('mesa');
    const tDave = await dave.relay.connect([dave.spaceKey.did]);
    await dave.store.sync(tDave);
    await dave.relay.disconnect();

    // Admin CLI renames Dave's handle from "mesa" -> "mesa-pro"
    const out: string[] = [];
    const errOut: string[] = [];
    const exitCode = await runAdminCli(
      [
        '--url',
        adminUrl,
        '--token',
        ADMIN_TOKEN,
        '--actor',
        'test-cli',
        'spaces',
        'set-handle',
        'mesa',
        'mesa-pro',
        '--reason',
        'Rebrand',
        '--json',
      ],
      {
        stdout: (line) => out.push(line),
        stderr: (line) => errOut.push(line),
      },
    );
    expect(errOut.join('\n')).toBe('');
    expect(exitCode).toBe(0);

    const parsed = JSON.parse(out.join('\n')) as {
      space: { subdomain: string };
      previousHandle: string;
      leaseReceipt: unknown;
    };
    expect(parsed.previousHandle).toBe('mesa');
    expect(parsed.space.subdomain).toBe('mesa-pro');
    expect(
      verifyHandleLeaseReceipt(parsed.leaseReceipt, {
        expectedIssuerDid: server.handleRegistrySigner.issuerDid,
      }),
    ).toBe(true);

    // Old "mesa" pathed link now 301-redirects to "mesa-pro.sites.localhost"
    const aliasRedirect = await fetch(`${baseUrl}/@mesa`, {
      headers: { 'x-molecular-host': 'sites.localhost' },
      redirect: 'manual',
    });
    expect(aliasRedirect.status).toBe(301);
    expect(aliasRedirect.headers.get('location')).toBe('http://mesa-pro.sites.localhost/');
  });

  it('creates, lists, revokes, and atomically redeems single-use plan activation vouchers to unlock vanity subdomain claims', async () => {
    const clockMs = Date.parse('2026-11-30T12:00:00.000Z');
    const { server, adminService, baseUrl, adminUrl } = await startClockedServer(() => clockMs);

    const runCli = async (args: string[]) => {
      const out: string[] = [];
      const err: string[] = [];
      const code = await runAdminCli(
        ['--url', adminUrl, '--token', ADMIN_TOKEN, '--actor', 'test-cli', ...args],
        {
          stdout: (line) => out.push(line),
          stderr: (line) => err.push(line),
        },
      );
      return { code, stdout: out.join('\n'), stderr: err.join('\n') };
    };

    // 1. Admin CLI mints 2 single-use Starter vouchers
    const createRes = await runCli([
      'vouchers',
      'create',
      '--tier',
      'starter',
      '--days',
      '365',
      '--count',
      '2',
      '--note',
      'Pilot launch',
      '--json',
    ]);
    expect(createRes.code).toBe(0);
    const created = JSON.parse(createRes.stdout) as {
      vouchers: Array<{ id: string; code: string; codePrefix: string; planTier: string }>;
    };
    expect(created.vouchers).toHaveLength(2);
    const [v1, v2] = created.vouchers;
    expect(v1!.code).toMatch(/^MOL-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/);

    // 2. Listing vouchers never leaks plaintext codes
    const listRes = await runCli(['vouchers', 'list', '--json']);
    expect(listRes.code).toBe(0);
    expect(listRes.stdout).not.toContain(v1!.code);
    expect(listRes.stdout).toContain(v1!.codePrefix);

    // 3. Revoke voucher #2
    const revokeRes = await runCli(['vouchers', 'revoke', v2!.id, '--reason', 'Voided']);
    expect(revokeRes.code).toBe(0);

    // 4. Free user registers "luna" (gets luna-xyz + 30d hold on luna)
    const user = await createPublishedSpace(baseUrl, 'Luna Bakery');
    const reg = await user.relay.registerSpace({
      spaceDid: user.spaceKey.did,
      subdomain: 'luna',
    });
    expect(reg.subdomain).toMatch(/^luna-[a-z]{3}$/);
    expect(reg.reservedHandle?.handle).toBe('luna');

    // Revoked voucher fails with 400 VOUCHER_INVALID
    await expect(user.relay.redeemVoucher(v2!.code)).rejects.toMatchObject({
      status: 400,
      code: 'VOUCHER_INVALID',
    } satisfies Partial<ShimHttpError>);

    // 5. Redeem valid voucher #1 (lowercase + stripped hyphens to test normalization)
    const redeemed = await user.relay.redeemVoucher(v1!.code.toLowerCase().replace(/-/g, ''));
    expect(redeemed.planTier).toBe('starter');
    expect(redeemed.quota.planTier).toBe('starter');
    expect(redeemed.planExpiresAt).toBe(new Date(clockMs + 365 * MS_PER_DAY).toISOString());

    // Double-redemption is rejected
    await expect(user.relay.redeemVoucher(v1!.code)).rejects.toMatchObject({
      status: 400,
      code: 'VOUCHER_INVALID',
    } satisfies Partial<ShimHttpError>);

    // User can now claim their reserved vanity subdomain immediately!
    const claimed = await user.relay.claimHandle(user.spaceKey.did, 'luna');
    expect(claimed.subdomain).toBe('luna');
    expect(claimed.handleLease?.payload.kind).toBe('vanity_subdomain');

    // 6. Pro account cannot accidentally burn a Starter voucher (409 ALREADY_HIGHER_TIER)
    const v3Res = await runCli(['vouchers', 'create', '--tier', 'starter', '--json']);
    const v3 = (JSON.parse(v3Res.stdout) as { vouchers: Array<{ id: string; code: string }> })
      .vouchers[0]!;
    adminService.updateAccountPlan(user.identity.getAccountId()!, {
      planTier: 'pro',
      reason: 'pro-upgrade',
      actor: 'test',
    });
    await expect(user.relay.redeemVoucher(v3.code)).rejects.toMatchObject({
      status: 409,
      code: 'ALREADY_HIGHER_TIER',
    } satisfies Partial<ShimHttpError>);
    // Confirm v3 remained unconsumed (active)
    expect(server.controlDb.findPlanVoucherById(v3.id)?.status).toBe('active');

    // 7. Admin HTML Dashboard: login + create & revoke voucher via CSRF-protected HTML forms
    const loginRes = await fetch(`${adminUrl}/admin/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: adminUrl,
      },
      body: new URLSearchParams({ token: ADMIN_TOKEN }).toString(),
      redirect: 'manual',
    });
    expect(loginRes.status).toBe(302);
    const cookieHeader = (loginRes.headers.get('set-cookie') ?? '').split(';')[0]!;
    expect(cookieHeader).toContain('molecular_admin_sid=');

    const vouchersPageRes = await fetch(`${adminUrl}/admin/vouchers`, {
      headers: { Cookie: cookieHeader },
    });
    expect(vouchersPageRes.status).toBe(200);
    const vouchersHtml = await vouchersPageRes.text();
    const csrfMatch = vouchersHtml.match(/name="_csrf" value="([^"]+)"/);
    expect(csrfMatch?.[1]).toBeTruthy();
    const csrfToken = csrfMatch![1]!;

    const htmlCreateRes = await fetch(`${adminUrl}/admin/vouchers/create`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: cookieHeader,
        Origin: adminUrl,
      },
      body: new URLSearchParams({
        _csrf: csrfToken,
        planTier: 'pro',
        durationDays: '90',
        count: '1',
        note: 'Admin UI test',
      }).toString(),
    });
    expect(htmlCreateRes.status).toBe(200);
    const createdHtml = await htmlCreateRes.text();
    expect(createdHtml).toContain('Newly Generated Activation Codes');
    const codeMatch = createdHtml.match(/MOL-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}/);
    expect(codeMatch?.[0]).toBeTruthy();

    // Subsequent GET /admin/vouchers no longer shows the plaintext code
    const reloadHtml = await (
      await fetch(`${adminUrl}/admin/vouchers`, { headers: { Cookie: cookieHeader } })
    ).text();
    expect(reloadHtml).not.toContain(codeMatch![0]);
  });
});
