import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { ResendMailer } from '../src/auth/resend-mailer.js';
import { loadServerConfigFromEnv } from '../src/config.js';

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('ServerConfig KEK persistence & production fail-fast', () => {
  it('persists a local dev KEK across restarts when MOLECULAR_DEV_MODE=true', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-kek-'));
    tempDirs.push(dir);

    const cfg1 = loadServerConfigFromEnv({
      MOLECULAR_DEV_MODE: 'true',
      MOLECULAR_DATA_DIR: dir,
    });
    const cfg2 = loadServerConfigFromEnv({
      MOLECULAR_DEV_MODE: 'true',
      MOLECULAR_DATA_DIR: dir,
    });

    expect(cfg1.vaultKek.byteLength).toBe(32);
    expect(cfg2.vaultKek).toEqual(cfg1.vaultKek);
    expect(cfg1.publicBaseUrl).toBe('http://127.0.0.1:3000');
    expect(cfg1.cdnBaseUrl).toBe('http://127.0.0.1:3000/media');
  });

  it('throws in production when MOLECULAR_VAULT_KEK is missing', () => {
    expect(() => loadServerConfigFromEnv({})).toThrow(/MOLECULAR_VAULT_KEK is required/);
  });

  it('loads network-isolated admin config defaulting to 127.0.0.1:3001 and rejects weak tokens', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-admin-cfg-'));
    tempDirs.push(dir);

    const cfg = loadServerConfigFromEnv({
      MOLECULAR_DEV_MODE: 'true',
      MOLECULAR_DATA_DIR: dir,
      MOLECULAR_ADMIN_TOKEN: 'super-secret-admin-token-1234',
    });

    expect(cfg.admin).toEqual({
      host: '127.0.0.1',
      port: 3001,
      token: 'super-secret-admin-token-1234',
      sessionTtlSeconds: 4 * 60 * 60,
    });

    expect(() =>
      loadServerConfigFromEnv({
        MOLECULAR_DEV_MODE: 'true',
        MOLECULAR_DATA_DIR: dir,
        MOLECULAR_ADMIN_TOKEN: 'too-short',
      }),
    ).toThrow(/at least 16 characters/);
  });

  it('loads Resend mailer and DigitalOcean Spaces public-read ACL config and sends magic links via Resend HTTP API', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-prod-cfg-'));
    tempDirs.push(dir);
    const kek = Buffer.alloc(32, 7).toString('base64url');

    const cfg = loadServerConfigFromEnv({
      MOLECULAR_DATA_DIR: dir,
      MOLECULAR_VAULT_KEK: kek,
      MOLECULAR_CORE_DOMAIN: 'app.pubmol.online',
      MOLECULAR_STOREFRONT_DOMAIN: 'sites.pubmol.online',
      MOLECULAR_PUBLIC_BASE_URL: 'https://app.pubmol.online',
      MOLECULAR_RESEND_API_KEY: 're_test_12345',
      MOLECULAR_MAIL_FROM: 'Molecular <auth@pubmol.online>',
      MOLECULAR_S3_ENDPOINT: 'https://nyc3.digitaloceanspaces.com',
      MOLECULAR_S3_REGION: 'nyc3',
      MOLECULAR_S3_BUCKET: 'pubmol-media',
      MOLECULAR_S3_ACCESS_KEY_ID: 'do-key',
      MOLECULAR_S3_SECRET_ACCESS_KEY: 'do-secret',
      MOLECULAR_S3_ACL: 'public-read',
    });

    expect(cfg.mailer).toEqual({
      provider: 'resend',
      apiKey: 're_test_12345',
      from: 'Molecular <auth@pubmol.online>',
    });
    expect(cfg.s3?.acl).toBe('public-read');
    expect(cfg.s3?.forcePathStyle).toBe(false);

    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const mailer = new ResendMailer({
      apiKey: cfg.mailer!.apiKey,
      from: cfg.mailer!.from,
      appBaseUrl: cfg.publicBaseUrl,
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        calls.push({ url: String(url), init });
        return new Response(JSON.stringify({ id: 'email_1' }), { status: 200 });
      }) as typeof fetch,
    });

    await mailer.sendMagicLink({
      email: 'owner@clinic.example',
      magicToken: 'tok_abc_123',
      expiresAt: '2026-11-30T12:00:00.000Z',
    });

    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe('https://api.resend.com/emails');
    const body = JSON.parse(String(calls[0]!.init?.body)) as {
      from: string;
      to: string[];
      text: string;
      html: string;
    };
    expect(body.from).toBe('Molecular <auth@pubmol.online>');
    expect(body.to).toEqual(['owner@clinic.example']);
    expect(body.text).toContain(
      'https://app.pubmol.online/onboarding?email=owner%40clinic.example&token=tok_abc_123',
    );
    expect(body.html).toContain('tok_abc_123');
  });
});
