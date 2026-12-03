import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { z } from 'zod';

export const GIB = 1024 * 1024 * 1024;
export const MIB = 1024 * 1024;

export const DEFAULT_HABITAT_QUOTAS = {
  filesBytes: 10 * GIB,
  docsBytes: 1 * GIB,
  mediaBytes: 1 * GIB,
  recordsBytes: 1 * GIB,
} as const;

export const DEFAULT_GROUP_QUOTAS = {
  filesBytes: 10 * GIB,
  docsBytes: 1 * GIB,
  recordsBytes: 256 * MIB,
} as const;

export const FolderSyncModeSchema = z.enum(['protected', 'receive-only', 'two-way']);
export type FolderSyncMode = z.infer<typeof FolderSyncModeSchema>;

export const StorageCategorySchema = z.enum(['files', 'docs', 'media', 'records']);
export type StorageCategory = z.infer<typeof StorageCategorySchema>;

export const FolderMappingConfigSchema = z.object({
  path: z.string().min(1),
  enabled: z.boolean().default(true),
  syncMode: FolderSyncModeSchema.default('protected'),
});
export type FolderMappingConfig = z.infer<typeof FolderMappingConfigSchema>;

export const HabitatQuotasSchema = z.object({
  filesBytes: z.number().int().positive().default(DEFAULT_HABITAT_QUOTAS.filesBytes),
  docsBytes: z.number().int().positive().default(DEFAULT_HABITAT_QUOTAS.docsBytes),
  mediaBytes: z.number().int().positive().default(DEFAULT_HABITAT_QUOTAS.mediaBytes),
  recordsBytes: z.number().int().positive().default(DEFAULT_HABITAT_QUOTAS.recordsBytes),
});
export type HabitatQuotas = z.infer<typeof HabitatQuotasSchema>;

export const GroupQuotasSchema = z.object({
  filesBytes: z.number().int().positive().default(DEFAULT_GROUP_QUOTAS.filesBytes),
  docsBytes: z.number().int().positive().default(DEFAULT_GROUP_QUOTAS.docsBytes),
  recordsBytes: z.number().int().positive().default(DEFAULT_GROUP_QUOTAS.recordsBytes),
});
export type GroupQuotas = z.infer<typeof GroupQuotasSchema>;

export const GroupNodeConfigSchema = z.object({
  spaceDid: z.string().min(1),
  label: z.string().min(1).max(120),
  slug: z.string().min(1).max(80),
  enabled: z.boolean().default(true),
  quotas: GroupQuotasSchema,
  folders: z.object({
    files: FolderMappingConfigSchema,
    docs: FolderMappingConfigSchema,
  }),
});
export type GroupNodeConfig = z.infer<typeof GroupNodeConfigSchema>;

export const SnapshotPolicySchema = z.object({
  enabled: z.boolean().default(true),
  retainHourly: z.number().int().min(0).max(24).default(1),
  retainDaily: z.number().int().min(0).max(30).default(1),
  retainWeekly: z.number().int().min(0).max(12).default(1),
});
export type SnapshotPolicy = z.infer<typeof SnapshotPolicySchema>;

export const LockPolicySchema = z.object({
  defaultTtlSeconds: z.number().int().min(60).max(86_400).default(3_600),
  autoCommitDebounceMs: z.number().int().min(200).max(60_000).default(2_000),
});
export type LockPolicy = z.infer<typeof LockPolicySchema>;

export const NodeConfigSchema = z.object({
  version: z.literal(1),
  syncRootDir: z.string().min(1),
  habitat: z.object({
    quotas: HabitatQuotasSchema,
    folders: z.object({
      files: FolderMappingConfigSchema,
      docs: FolderMappingConfigSchema,
      media: FolderMappingConfigSchema,
    }),
  }),
  groups: z.record(z.string(), GroupNodeConfigSchema).default({}),
  snapshots: SnapshotPolicySchema,
  locks: LockPolicySchema,
});
export type NodeConfig = z.infer<typeof NodeConfigSchema>;

export function resolveDefaultSyncRootDir(env: NodeJS.ProcessEnv = process.env): string {
  const fromEnv = env.MOLECULAR_NODE_SYNC_DIR?.trim();
  if (fromEnv) {
    return path.resolve(fromEnv);
  }
  return path.join(os.homedir(), 'Molecular');
}

export function getConfigPath(dataDir: string): string {
  return path.join(path.resolve(dataDir), 'config.json');
}

export function sanitizeGroupSlug(label: string): string {
  const cleaned = label
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  return cleaned || 'group';
}

export function createDefaultNodeConfig(syncRootDir = resolveDefaultSyncRootDir()): NodeConfig {
  const root = path.resolve(syncRootDir);
  return NodeConfigSchema.parse({
    version: 1,
    syncRootDir: root,
    habitat: {
      quotas: { ...DEFAULT_HABITAT_QUOTAS },
      folders: {
        files: {
          path: path.join(root, 'habitat', 'files'),
          enabled: true,
          syncMode: 'protected',
        },
        docs: {
          path: path.join(root, 'habitat', 'docs'),
          enabled: true,
          syncMode: 'protected',
        },
        media: {
          path: path.join(root, 'habitat', 'media'),
          enabled: true,
          syncMode: 'protected',
        },
      },
    },
    groups: {},
    snapshots: {
      enabled: true,
      retainHourly: 1,
      retainDaily: 1,
      retainWeekly: 1,
    },
    locks: {
      defaultTtlSeconds: 3_600,
      autoCommitDebounceMs: 2_000,
    },
  });
}

export function createDefaultGroupNodeConfig(
  syncRootDir: string,
  spaceDid: string,
  label: string,
): GroupNodeConfig {
  const slug = sanitizeGroupSlug(label);
  const groupRoot = path.join(path.resolve(syncRootDir), 'groups', slug);
  return GroupNodeConfigSchema.parse({
    spaceDid,
    label,
    slug,
    enabled: true,
    quotas: { ...DEFAULT_GROUP_QUOTAS },
    folders: {
      files: {
        path: path.join(groupRoot, 'files'),
        enabled: true,
        syncMode: 'protected',
      },
      docs: {
        path: path.join(groupRoot, 'docs'),
        enabled: true,
        syncMode: 'protected',
      },
    },
  });
}

export async function loadNodeConfig(
  dataDir: string,
  defaultSyncRootDir?: string,
): Promise<NodeConfig> {
  const configPath = getConfigPath(dataDir);
  try {
    const raw = await fs.readFile(configPath, 'utf8');
    return NodeConfigSchema.parse(JSON.parse(raw));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return createDefaultNodeConfig(defaultSyncRootDir);
    }
    throw err;
  }
}

export async function saveNodeConfig(dataDir: string, config: NodeConfig): Promise<string> {
  const validated = NodeConfigSchema.parse(config);
  const resolvedDir = path.resolve(dataDir);
  await fs.mkdir(resolvedDir, { recursive: true, mode: 0o700 });
  const targetPath = getConfigPath(resolvedDir);
  const tmpPath = `${targetPath}.${crypto.randomUUID().slice(0, 8)}.tmp`;

  try {
    await fs.writeFile(tmpPath, `${JSON.stringify(validated, null, 2)}\n`, 'utf8');
    await fs.rename(tmpPath, targetPath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  }
  return targetPath;
}

export function setNodeCategoryQuota(
  config: NodeConfig,
  scope: 'habitat' | string,
  category: StorageCategory,
  bytes: number,
): NodeConfig {
  if (!Number.isInteger(bytes) || bytes <= 0) {
    throw new Error('Quota must be a positive integer byte count.');
  }
  const next: NodeConfig = structuredClone(config);
  if (scope === 'habitat') {
    const key = `${category}Bytes` as keyof HabitatQuotas;
    next.habitat.quotas[key] = bytes;
    return NodeConfigSchema.parse(next);
  }
  const group = next.groups[scope];
  if (!group) {
    throw new Error(`Unknown Group Space "${scope}" in node config.`);
  }
  if (category === 'media') {
    throw new Error('Group Spaces only have files, docs, and records quotas.');
  }
  const key = `${category}Bytes` as keyof GroupQuotas;
  group.quotas[key] = bytes;
  return NodeConfigSchema.parse(next);
}

export function setNodeFolderMode(
  config: NodeConfig,
  scope: 'habitat' | string,
  category: 'files' | 'docs' | 'media',
  syncMode: FolderSyncMode,
  enabled?: boolean,
): NodeConfig {
  const next: NodeConfig = structuredClone(config);
  if (scope === 'habitat') {
    next.habitat.folders[category].syncMode = syncMode;
    if (enabled !== undefined) {
      next.habitat.folders[category].enabled = enabled;
    }
    return NodeConfigSchema.parse(next);
  }
  const group = next.groups[scope];
  if (!group) {
    throw new Error(`Unknown Group Space "${scope}" in node config.`);
  }
  if (category === 'media') {
    throw new Error('Group Spaces do not have a separate media folder.');
  }
  group.folders[category].syncMode = syncMode;
  if (enabled !== undefined) {
    group.folders[category].enabled = enabled;
  }
  return NodeConfigSchema.parse(next);
}
