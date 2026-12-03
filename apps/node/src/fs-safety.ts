import fs from 'node:fs/promises';
import path from 'node:path';

export const EXTERNAL_SYNC_MARKERS = [
  '.stfolder',
  '.stignore',
  '.stversions',
  '.dropbox',
  '.dropbox.cache',
  '.owncloudsync.log',
  '.nextcloudsync.log',
  '.megaignore',
] as const;

/**
 * Verifies that `targetPath` (and its deepest existing ancestor) resolves via
 * `fs.realpath` strictly inside `rootDir`, preventing symlink escapes.
 * Also rejects `targetPath` if it is itself a symbolic link.
 */
export async function assertRealPathInsideRoot(
  rootDir: string,
  targetPath: string,
): Promise<void> {
  const resolvedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(targetPath);

  if (
    resolvedTarget !== resolvedRoot &&
    !resolvedTarget.startsWith(`${resolvedRoot}${path.sep}`)
  ) {
    throw new Error(`Unsafe path "${targetPath}" escapes sync root "${rootDir}".`);
  }

  let rootReal: string;
  try {
    rootReal = await fs.realpath(resolvedRoot);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      rootReal = resolvedRoot;
    } else {
      throw err;
    }
  }

  try {
    const targetLstat = await fs.lstat(resolvedTarget);
    if (targetLstat.isSymbolicLink()) {
      throw new Error(`Refusing to follow symbolic link "${targetPath}".`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }

  // Walk up to the deepest existing ancestor and verify its realpath is inside rootReal.
  let probe = resolvedTarget;
  while (true) {
    try {
      const ancestorReal = await fs.realpath(probe);
      if (
        ancestorReal !== rootReal &&
        !ancestorReal.startsWith(`${rootReal}${path.sep}`)
      ) {
        throw new Error(
          `Unsafe path "${targetPath}" resolves outside sync root "${rootDir}" via symlink.`,
        );
      }
      return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
      const parent = path.dirname(probe);
      if (parent === probe || probe === resolvedRoot) {
        return;
      }
      probe = parent;
    }
  }
}

/**
 * Scans `dirPath` for marker files/folders belonging to other sync tools
 * (Syncthing, Dropbox, Nextcloud/ownCloud, MEGA) so we can warn the user.
 */
export async function detectExternalSyncMarkers(dirPath: string): Promise<string[]> {
  const resolved = path.resolve(dirPath);
  const found: string[] = [];
  for (const marker of EXTERNAL_SYNC_MARKERS) {
    try {
      await fs.lstat(path.join(resolved, marker));
      found.push(marker);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        // Ignore permission/other stat errors when probing optional markers
      }
    }
  }
  return found;
}

/**
 * Checks whether a sensitive file (e.g. `keystore.json`) has permissions
 * stricter than group/world-accessible (`0600` or `0400`) on POSIX systems.
 */
export async function checkFilePermissionsStrict(
  filePath: string,
): Promise<{ ok: boolean; modeOctal?: string }> {
  if (process.platform === 'win32') {
    return { ok: true };
  }
  try {
    const stat = await fs.stat(filePath);
    const permBits = stat.mode & 0o777;
    if ((permBits & 0o077) !== 0) {
      return {
        ok: false,
        modeOctal: permBits.toString(8).padStart(3, '0'),
      };
    }
    return { ok: true };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return { ok: true };
    }
    throw err;
  }
}

/**
 * Refuses to run as UID 0 (`root`) unless explicitly overridden via
 * `--allow-root` or `MOLECULAR_NODE_ALLOW_ROOT=1`.
 */
export function assertNotRunningAsRoot(options: {
  allowRoot?: boolean;
  env?: NodeJS.ProcessEnv;
  getUid?: () => number;
} = {}): void {
  const getUid = options.getUid ?? process.getuid;
  if (!getUid) {
    return;
  }
  if (getUid() !== 0) {
    return;
  }
  const envAllowed = options.env?.MOLECULAR_NODE_ALLOW_ROOT === '1';
  if (options.allowRoot || envAllowed) {
    return;
  }
  throw new Error(
    'Refusing to run molecular-node as root (UID 0). Run as a regular user, or pass --allow-root (or MOLECULAR_NODE_ALLOW_ROOT=1) if intentional.',
  );
}
