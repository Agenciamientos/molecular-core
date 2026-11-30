import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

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
});
