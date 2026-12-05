import { describe, it, expect, vi } from 'vitest';
import { execFile } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { EXIT, type Io } from '../src/output.js';
import { runHealth } from '../src/verbs/health.js';
import { emptyProfile } from '../src/profiles.js';
import type { VerbServer } from '../src/verbs/fetch.js';
import { VERSION } from '../src/version.js';

/**
 * `skill-reference/SETUP.md` is the ONE canonical fpx setup text that every fpx
 * skill in the fleet copies into its own `references/` at publish time (a
 * published `.skill` must be self-contained, so it cannot link here). It
 * ships inside @fetchproxy/cli so the copy a skill takes always matches the
 * CLI it was taken from. These tests keep the facts it states tied to code.
 */
const PKG = join(import.meta.dirname, '..');
const REL = 'skill-reference/SETUP.md';
const FILE = join(PKG, REL);
const run = promisify(execFile);

describe('skill-reference/SETUP.md', () => {
  it('exists', () => {
    expect(existsSync(FILE)).toBe(true);
  });

  it('ships in the npm package', async () => {
    const { stdout } = await run('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
      cwd: PKG,
      maxBuffer: 16 * 1024 * 1024,
    });
    const [pack] = JSON.parse(stdout) as { files: { path: string }[] }[];
    expect(pack!.files.map((f) => f.path)).toContain(REL);
  }, 60_000);

  it('documents exactly the exit codes the CLI defines', () => {
    const text = readFileSync(FILE, 'utf8');
    // Rows look like: | `2` | `BRIDGE` | meaning … |
    const rows = [...text.matchAll(/^\|\s*`(\d+)`\s*\|\s*`([A-Z_]+)`\s*\|/gm)].map(
      (m) => [m[2]!, Number(m[1])] as const,
    );
    expect(Object.fromEntries(rows)).toEqual({ ...EXIT });
    expect(rows).toHaveLength(Object.keys(EXIT).length);
  });

  it('says the pair code is 8 digits in XXXX-XXXX form', () => {
    const text = readFileSync(FILE, 'utf8');
    expect(text).toMatch(/8-digit/);
    expect(text).toMatch(/\b\d{4}-\d{4}\b/);
  });

  it('says health shows the fpx version, not a @fetchproxy/server version', () => {
    const text = readFileSync(FILE, 'utf8');
    // bridgeHealth().serverVersion is the `version` label fpx passes in, which
    // is its own CLI VERSION (pinned below), not the server package version.
    expect(text).not.toMatch(/@fetchproxy\/server`? version/);
    expect(text).toMatch(/`fpx` \(`@fetchproxy\/cli`\) version/);
    expect(text).toMatch(/serverVersion/);
  });

  it('does not claim non-2xx handling for graphql/download that lives in the extension', () => {
    const text = readFileSync(FILE, 'utf8');
    expect(text).not.toMatch(/Every other verb exits `0` once the bridge round trip succeeds/);
  });
});

/**
 * SETUP.md says `fpx health` never dials the bridge. Pin the behaviour the
 * sentence describes: health loads identity (`listen()`), snapshots, and
 * makes no bridge call — so it cannot see another process's bridge, nor even
 * open one of its own.
 */
describe('fpx health makes no bridge round trip', () => {
  it('calls listen + bridgeHealth and nothing that dials', async () => {
    const outs: string[] = [];
    const io: Io = { out: (l) => outs.push(l), err: () => {} };
    const server = {
      listen: vi.fn(async () => {}),
      close: vi.fn(async () => {}),
      connect: vi.fn(async () => {}),
      request: vi.fn(async () => ({ status: 200, body: '', url: '' })),
      bridgeHealth: vi.fn(() => ({ role: null, session: { state: 'not_listening' } })),
    } as unknown as VerbServer;
    const code = await runHealth({ kind: 'health', profile: 'x' }, emptyProfile(['x.com']), io, () => server);
    expect(code).toBe(EXIT.OK);
    expect(server.listen).toHaveBeenCalledTimes(1);
    expect(server.bridgeHealth).toHaveBeenCalledTimes(1);
    expect((server as unknown as { connect: ReturnType<typeof vi.fn> }).connect).not.toHaveBeenCalled();
    expect(server.request).not.toHaveBeenCalled();
  });

  it('labels the snapshot with the fpx CLI VERSION', async () => {
    const io: Io = { out: () => {}, err: () => {} };
    let version: string | undefined;
    const server = {
      listen: vi.fn(async () => {}),
      close: vi.fn(async () => {}),
      request: vi.fn(),
      bridgeHealth: vi.fn(() => ({})),
    } as unknown as VerbServer;
    await runHealth({ kind: 'health', profile: 'x' }, emptyProfile(['x.com']), io, (opts) => {
      version = (opts as { version?: string }).version;
      return server;
    });
    expect(version).toBe(VERSION);
  });
});
