import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  createDefaultGroupNodeConfig,
  createDefaultNodeConfig,
  DEFAULT_GROUP_QUOTAS,
  DEFAULT_HABITAT_QUOTAS,
  GIB,
  loadNodeConfig,
  MIB,
  saveNodeConfig,
  setNodeCategoryQuota,
  setNodeFolderMode,
} from '../src/config.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-cfg-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Node Categorized Config', () => {
  it('provides sensible defaults (10GB files, 50MB docs, protected mode)', () => {
    const cfg = createDefaultNodeConfig('/tmp/mol-sync');
    expect(cfg.habitat.quotas).toEqual(DEFAULT_HABITAT_QUOTAS);
    expect(cfg.habitat.quotas.filesBytes).toBe(10 * GIB);
    expect(cfg.habitat.quotas.docsBytes).toBe(50 * MIB);
    expect(cfg.habitat.folders.files.syncMode).toBe('protected');
    expect(cfg.habitat.folders.docs.enabled).toBe(true);
    expect(cfg.habitat.folders.docs.syncMode).toBe('protected');
  });

  it('loads legacy config.json containing media/records fields without error', async () => {
    const dir = await makeTempDir();
    const legacy = {
      version: 1,
      syncRootDir: path.join(dir, 'sync'),
      habitat: {
        quotas: {
          filesBytes: 20 * GIB,
          docsBytes: 2 * GIB,
          mediaBytes: 1 * GIB,
          recordsBytes: 1 * GIB,
        },
        folders: {
          files: { path: path.join(dir, 'sync', 'habitat', 'files'), enabled: true, syncMode: 'protected' },
          docs: { path: path.join(dir, 'sync', 'habitat', 'docs'), enabled: true, syncMode: 'protected' },
          media: { path: path.join(dir, 'sync', 'habitat', 'media'), enabled: true, syncMode: 'protected' },
        },
      },
      groups: {},
      snapshots: { enabled: true, retainHourly: 1, retainDaily: 1, retainWeekly: 1 },
      locks: { defaultTtlSeconds: 3600, autoCommitDebounceMs: 2000 },
    };
    await fs.writeFile(path.join(dir, 'config.json'), JSON.stringify(legacy, null, 2), 'utf8');
    const loaded = await loadNodeConfig(dir);
    expect(loaded.habitat.quotas.filesBytes).toBe(20 * GIB);
    expect(loaded.habitat.quotas.docsBytes).toBe(2 * GIB);
  });

  it('saves, loads, and updates Habitat and Group quotas & sync modes', async () => {
    const dir = await makeTempDir();
    let cfg = await loadNodeConfig(dir, path.join(dir, 'sync'));

    const groupDid = 'did:key:z6MkGroupSpaceConfigTest01';
    cfg.groups[groupDid] = createDefaultGroupNodeConfig(cfg.syncRootDir, groupDid, 'Design Team');
    expect(cfg.groups[groupDid]!.quotas).toEqual(DEFAULT_GROUP_QUOTAS);
    expect(cfg.groups[groupDid]!.slug).toBe('design-team');

    cfg = setNodeCategoryQuota(cfg, 'habitat', 'files', 25 * GIB);
    cfg = setNodeCategoryQuota(cfg, 'habitat', 'docs', 512 * MIB);
    cfg = setNodeCategoryQuota(cfg, groupDid, 'docs', 2 * GIB);
    cfg = setNodeFolderMode(cfg, 'habitat', 'files', 'receive-only', true);
    cfg = setNodeFolderMode(cfg, groupDid, 'docs', 'two-way', true);

    await saveNodeConfig(dir, cfg);
    const reloaded = await loadNodeConfig(dir);

    expect(reloaded.habitat.quotas.filesBytes).toBe(25 * GIB);
    expect(reloaded.habitat.quotas.docsBytes).toBe(512 * MIB);
    expect(reloaded.habitat.folders.files.syncMode).toBe('receive-only');
    expect(reloaded.groups[groupDid]!.quotas.docsBytes).toBe(2 * GIB);
    expect(reloaded.groups[groupDid]!.folders.docs.syncMode).toBe('two-way');
    expect(reloaded.groups[groupDid]!.folders.docs.enabled).toBe(true);
  });
});
