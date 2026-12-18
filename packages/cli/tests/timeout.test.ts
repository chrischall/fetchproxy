import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  FetchproxyTimeoutError, protocolErrorFrom, VERB_DEADLINE_GRACE_MS,
} from '@fetchproxy/server';
import { parseCliArgs } from '../src/args.js';
import { runCli } from '../src/main.js';
import { EXIT, UsageError, type Io } from '../src/output.js';
import { emptyProfile, saveProfiles } from '../src/profiles.js';
import { MAX_TIMEOUT_MS, MAX_TIMER_MS } from '../src/timeout.js';
import type { VerbServer, VerbServerFactory } from '../src/verbs/fetch.js';

const URL_ = 'https://www.example.com/report';

function memIo(): Io & { outs: string[]; errs: string[] } {
  const outs: string[] = []; const errs: string[] = [];
  return { outs, errs, out: (l) => outs.push(l), err: (l) => errs.push(l) };
}

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'fpx-timeout-'));
  saveProfiles({
    p: {
      ...emptyProfile(['example.com']),
      download: true, captureRedirect: true, inPage: true,
      captureHeaders: [{ headerName: 'authorization', host: 'example.com' }],
    },
  }, home);
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

/** Run the CLI against a stub server, recording what the factory was given. */
async function run(
  argv: string[],
  env: Record<string, string | undefined> = {},
  overrides: Partial<VerbServer> = {},
) {
  const opts: Parameters<VerbServerFactory>[0][] = [];
  const server = {
    listen: vi.fn(async () => {}), close: vi.fn(async () => {}),
    request: vi.fn(async () => ({ status: 200, body: 'ok', url: URL_ })),
    requestBytes: vi.fn(async () => { throw new Error('unused'); }),
    download: vi.fn(async () => ({ path: '/tmp/f', bytes: 1 })),
    captureRequestHeader: vi.fn(async () => 'v'),
    captureRedirect: vi.fn(async () => 'https://example.com/t'),
    bridgeHealth: vi.fn(() => ({})),
    ...overrides,
  };
  const io = memIo();
  const code = await runCli(argv, io, {
    home, env,
    makeServer: (o) => { opts.push(o); return server as unknown as VerbServer; },
  });
  return { code, opts, server, io, err: io.errs.join('\n') };
}

const FETCH_VERBS: [string, string[]][] = [
  ['get', ['get', URL_]],
  ['post-json', ['post-json', URL_, '{}']],
  ['request', ['request', URL_, '-X', 'PUT']],
  ['download', ['download', URL_]],
];

describe('--timeout parsing', () => {
  const timeout = (raw: string) =>
    (parseCliArgs(['get', URL_, '-p', 'p', `--timeout=${raw}`]) as { timeout?: { ms: number } })
      .timeout?.ms;

  it('is SECONDS on the command line and milliseconds inside', () => {
    expect(timeout('180')).toBe(180_000);
    expect(timeout('2.5')).toBe(2_500);
    expect(timeout('0')).toBe(0);
  });

  it('never rounds a small positive limit down to 0, which means no limit', () => {
    expect(timeout('0.0001')).toBe(1);
  });

  it.each(['-5', 'abc', '', ' ', 'NaN', 'Infinity', '30s', '0x10'])(
    'refuses %j as a usage error', (bad) => {
      expect(() => timeout(bad)).toThrow(UsageError);
      expect(() => timeout(bad)).toThrow(/--timeout expects/);
    });

  // Past 2^31-1 ms Node's setTimeout fires after 1 ms: "wait longer" would
  // turn into "fail at once". The reply grace the server adds counts too.
  it('refuses a value setTimeout cannot hold, and says 0 is the way to say forever', () => {
    expect(MAX_TIMEOUT_MS + VERB_DEADLINE_GRACE_MS).toBeLessThanOrEqual(2 ** 31 - 1);
    expect(timeout(String(MAX_TIMEOUT_MS / 1000))).toBe(MAX_TIMEOUT_MS);
    expect(() => timeout('2147484')).toThrow(/too large/);
  });

  it('a spaced negative value exits 1 too', async () => {
    const r = await run(['get', URL_, '-p', 'p', '--timeout', '-5']);
    expect(r.code).toBe(EXIT.USAGE);
    expect(r.opts).toEqual([]);
  });

  it('is refused, not ignored, on a verb it does not apply to', () => {
    expect(() => parseCliArgs(['capture', '-p', 'p', '--timeout', '60']))
      .toThrow(/--timeout does not apply to fpx capture/);
    try {
      parseCliArgs(['capture', '-p', 'p', '--timeout', '60']);
    } catch (e) {
      expect((e as UsageError).hint).toMatch(/--capture-timeout/);
    }
    expect(() => parseCliArgs(['cookies', '-p', 'p', '--timeout', '60'])).toThrow(UsageError);
  });
});

describe('the timeout reaches the server factory', () => {
  it.each(FETCH_VERBS)('%s: flag', async (_n, argv) => {
    const r = await run([...argv, '-p', 'p', '--timeout', '180']);
    expect(r.code).toBe(EXIT.OK);
    expect(r.opts[0]!.fetchTimeoutMs).toBe(180_000);
  });

  it.each(FETCH_VERBS)('%s: 0 disables the deadline', async (_n, argv) => {
    const r = await run([...argv, '-p', 'p', '--timeout', '0'], { FPX_TIMEOUT_MS: '5000' });
    expect(r.opts[0]!.fetchTimeoutMs).toBe(0);
  });

  it.each(FETCH_VERBS)('%s: FPX_TIMEOUT_MS, in milliseconds', async (_n, argv) => {
    const r = await run([...argv, '-p', 'p'], { FPX_TIMEOUT_MS: '90000' });
    expect(r.opts[0]!.fetchTimeoutMs).toBe(90_000);
  });

  it.each(FETCH_VERBS)('%s: the flag beats the environment', async (_n, argv) => {
    const r = await run([...argv, '-p', 'p', '--timeout', '10'], { FPX_TIMEOUT_MS: '90000' });
    expect(r.opts[0]!.fetchTimeoutMs).toBe(10_000);
  });

  it.each(FETCH_VERBS)('%s: neither leaves the library default alone', async (_n, argv) => {
    for (const env of [{}, { FPX_TIMEOUT_MS: '' }]) {
      const r = await run([...argv, '-p', 'p'], env);
      expect(r.opts[0]).not.toHaveProperty('fetchTimeoutMs');
      expect(r.opts[0]).not.toHaveProperty('bridgeReviveDelayMs');
    }
  });

  it.each(['-1', 'abc', '30s', ' ', 'Infinity', '99999999999'])(
    'FPX_TIMEOUT_MS=%j is a usage error before anything connects', async (bad) => {
      const r = await run(['get', URL_, '-p', 'p'], { FPX_TIMEOUT_MS: bad });
      expect(r.code).toBe(EXIT.USAGE);
      expect(r.err).toMatch(/FPX_TIMEOUT_MS/);
      expect(r.opts).toEqual([]);
    });

  it('a bad FPX_TIMEOUT_MS does not matter when the flag is given', async () => {
    const r = await run(['get', URL_, '-p', 'p', '--timeout', '10'], { FPX_TIMEOUT_MS: 'abc' });
    expect(r.code).toBe(EXIT.OK);
  });

  it('capture and capture-redirect ignore FPX_TIMEOUT_MS', async () => {
    for (const argv of [['capture'], ['capture-redirect', 'example.com']]) {
      const r = await run([...argv, '-p', 'p'], { FPX_TIMEOUT_MS: 'abc' });
      expect(r.code).toBe(EXIT.OK);
      expect(r.opts[0]).not.toHaveProperty('fetchTimeoutMs');
    }
  });
});

describe('one limit, spent once', () => {
  // The server re-sends a GET whose deadline passed, with the same deadline
  // again: `--timeout 300` would give up after ten minutes, having asked a slow
  // endpoint twice.
  it('turns off the re-send for a GET with a limit', async () => {
    const r = await run(['get', URL_, '-p', 'p', '--timeout', '300']);
    expect(r.opts[0]!.bridgeReviveDelayMs).toBe(0);
  });

  it('keeps it where a timeout can never re-send: no limit, or a write', async () => {
    const unlimited = await run(['get', URL_, '-p', 'p', '--timeout', '0']);
    expect(unlimited.opts[0]).not.toHaveProperty('bridgeReviveDelayMs');
    const post = await run(['post-json', URL_, '{}', '-p', 'p', '--timeout', '300']);
    expect(post.opts[0]).not.toHaveProperty('bridgeReviveDelayMs');
  });
});

describe('download tells the extension too', () => {
  // The extension abandons a download after its own 120 s unless the request
  // names a window, so the transport deadline alone cannot lengthen one.
  it('forwards the limit per call', async () => {
    const r = await run(['download', URL_, '-p', 'p', '--timeout', '600']);
    expect(r.server.download).toHaveBeenCalledWith(
      { url: URL_, filename: undefined, timeoutMs: 600_000 });
  });

  // 0 is not a legal window on the wire (positive integers only).
  it('sends the longest timer there is for 0', async () => {
    const r = await run(['download', URL_, '-p', 'p', '--timeout', '0']);
    expect(r.server.download).toHaveBeenCalledWith(
      { url: URL_, filename: undefined, timeoutMs: MAX_TIMER_MS });
  });
});

describe('the timeout error', () => {
  const timingOut = (timeoutMs: number): Partial<VerbServer> => ({
    request: vi.fn(async () => { throw new FetchproxyTimeoutError({ url: URL_, timeoutMs }); }),
  });

  it('names the default and points at --timeout', async () => {
    const r = await run(['get', URL_, '-p', 'p'], {}, timingOut(30_000));
    expect(r.code).toBe(EXIT.BRIDGE);
    expect(r.err).toMatch(/limit was 30s \(the default\)/);
    expect(r.err).toMatch(/--timeout <seconds>/);
  });

  it('names the flag or the variable the value came from', async () => {
    const flag = await run(['get', URL_, '-p', 'p', '--timeout', '90'], {}, timingOut(90_000));
    expect(flag.err).toMatch(/limit was 90s \(from --timeout\)/);
    const env = await run(['get', URL_, '-p', 'p'], { FPX_TIMEOUT_MS: '1500' }, timingOut(1_500));
    expect(env.err).toMatch(/limit was 1\.5s \(from FPX_TIMEOUT_MS\)/);
  });

  it('covers a download window the extension closed itself', async () => {
    const r = await run(['download', URL_, '-p', 'p', '--timeout', '200'], {}, {
      download: vi.fn(async () => { throw protocolErrorFrom('timeout', 'download'); }),
    });
    expect(r.err).toMatch(/limit was 200s \(from --timeout\)/);
  });

  // The extension has fixed limits of its own on these two paths. Blaming a
  // version mismatch, or suggesting a longer --timeout, would both be wrong.
  it.each([
    ['in-page fetch bridge timed out after 20000ms waiting for the MAIN world', '20s'],
    ['fetch threw: binary fetch timed out after 120000ms', '120s'],
  ])('says %j is not ours to raise', async (message, limit) => {
    const r = await run(['get', URL_, '-p', 'p', '--timeout', '600'], {}, {
      request: vi.fn(async () => { throw protocolErrorFrom(message); }),
    });
    expect(r.code).toBe(EXIT.BRIDGE);
    expect(r.err).toContain(`ContextMint Bridge's own fixed ${limit} limit`);
    expect(r.err).toMatch(/--timeout cannot raise it/);
    expect(r.err).not.toMatch(/version mismatch/);
  });
});

describe('fpx health shows the resolved fetchTimeoutMs', () => {
  // The REAL server: health never dials, and the point is that the number the
  // CLI resolved is the number the server will use.
  const health = async (env: Record<string, string>, ...flags: string[]) => {
    const io = memIo();
    const { FetchproxyServer } = await import('@fetchproxy/server');
    const code = await runCli(['health', '-p', 'p', ...flags], io, {
      home, env,
      makeServer: (o) =>
        new FetchproxyServer({ ...o, identityDir: home }) as unknown as VerbServer,
    });
    expect(code).toBe(EXIT.OK);
    return (JSON.parse(io.outs[0]!) as { fetchTimeoutMs: number }).fetchTimeoutMs;
  };

  it('default, environment, flag, and 0', async () => {
    expect(await health({})).toBe(30_000);
    expect(await health({ FPX_TIMEOUT_MS: '90000' })).toBe(90_000);
    expect(await health({ FPX_TIMEOUT_MS: '90000' }, '--timeout', '5')).toBe(5_000);
    expect(await health({ FPX_TIMEOUT_MS: '0' })).toBe(0);
  });
});
