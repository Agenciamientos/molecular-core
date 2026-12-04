import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';

import { afterEach, describe, expect, it } from 'vitest';

import { GIB, loadNodeConfig } from '../src/config.js';
import { parseSizeInput, runNodeTui } from '../src/tui.js';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'molecular-node-tui-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Interactive Terminal UI (TUI)', () => {
  it('parses human-friendly size inputs', () => {
    expect(parseSizeInput('10gb')).toBe(10 * GIB);
    expect(parseSizeInput('512mb')).toBe(512 * 1024 * 1024);
    expect(parseSizeInput('2.5G')).toBe(Math.round(2.5 * GIB));
    expect(() => parseSizeInput('abc')).toThrow(/Invalid size/i);
  });

  it('updates Habitat Files quota and Docs sync mode interactively via TUI', async () => {
    const dir = await makeTempDir();
    const input = new PassThrough();
    const output = new PassThrough();
    let rendered = '';
    output.on('data', (chunk) => {
      rendered += chunk.toString('utf8');
    });

    // Scripted interactive session:
    // '' (empty Enter) -> refreshes without quitting
    // 1 -> Edit quotas -> 1 (Files) -> 25gb
    // 2 -> Edit folder modes -> 2 (Docs) -> 1 (protected / enable)
    // q -> Quit
    const commands = ['', '1', '1', '25gb', '2', '2', '1', 'q'];
    const tuiPromise = runNodeTui({
      dataDir: dir,
      input,
      output,
      clearScreen: false,
    });

    for (const cmd of commands) {
      input.write(`${cmd}\n`);
    }
    input.end();

    const exitCode = await tuiPromise;
    expect(exitCode).toBe(0);
    expect(rendered).toContain('Molecular Companion Node — Interactive Settings (TUI)');
    expect(rendered).toContain('Daemon: Stopped');
    expect(rendered).not.toContain('Space Memory');
    expect(rendered).not.toContain('Media');
    expect(rendered).toContain('Updated Habitat files quota to 25.0 GB');
    expect(rendered).toContain('Set Habitat docs folder to "protected" mode');

    const saved = await loadNodeConfig(dir);
    expect(saved.habitat.quotas.filesBytes).toBe(25 * GIB);
    expect(saved.habitat.folders.docs.enabled).toBe(true);
    expect(saved.habitat.folders.docs.syncMode).toBe('protected');
  });
});
