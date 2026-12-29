import { describe, it, expect, afterEach, vi } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { WebSocket } from 'ws';
import { startPeer, type InternalPeerHandle } from '../src/peer.js';
import { loadOrCreateIdentity } from '../src/identity.js';
import { linkedPeer, type FakeConcentrator } from './helpers/concentrator.js';

// A host that is alive but not running (SIGSTOPped, or stuck in a loop) keeps
// its sockets open, so the peer never saw a 'close', never re-elected, and
// timed out every request for as long as the host stayed stuck. The peer now
// pings its host and hangs up when a ping goes unanswered; 'close' then does
// what it already did.

const INTERVAL = 50;

let peer: InternalPeerHandle | null = null;
let rig: FakeConcentrator | null = null;
let hung: WebSocket | null = null;
afterEach(async () => {
  vi.restoreAllMocks();
  peer?.close();
  peer = null;
  hung?.terminate(); // a paused socket never sees the close, and holds up the server's
  hung = null;
  await rig?.close();
  rig = null;
});

/** The host keeps the socket open and stops reading it. */
async function hang(): Promise<void> {
  hung = await rig!.socket();
  hung.pause();
}

async function link(hostPingIntervalMs: number): Promise<{ closes: () => number }> {
  const identity = await loadOrCreateIdentity('t', mkdtempSync(join(tmpdir(), 'fp-live-')));
  const linked = await linkedPeer({
    mcpId: 't:0.0.1:a3f7c91d2e8b4f56',
    identity,
    startPeer: startPeer as unknown as Parameters<typeof linkedPeer>[0]['startPeer'],
    peerOpts: { hostPingIntervalMs },
  });
  rig = linked.rig;
  peer = linked.peer as unknown as InternalPeerHandle;
  let closes = 0;
  peer.onClose(() => closes++);
  return { closes: () => closes };
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

describe('a peer notices a host that stopped answering', () => {
  it('hangs up when the host stops reading its socket', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { closes } = await link(INTERVAL);
    await hang();
    await vi.waitFor(() => expect(closes()).toBe(1), { timeout: 2_000 });
  });

  it('keeps a quiet but healthy host', async () => {
    const { closes } = await link(INTERVAL);
    await sleep(INTERVAL * 8);
    expect(closes()).toBe(0);
  });

  it('does not blame the host when this process was the one that stopped', async () => {
    const { closes } = await link(INTERVAL);
    const ws = peer!.ws;
    const ping = ws.ping.bind(ws);
    let stalled = false;
    vi.spyOn(ws, 'ping').mockImplementation(((...a: []) => {
      ping(...a);
      if (stalled) return;
      stalled = true;
      // Block before the pong can be read, past the next check.
      process.nextTick(() => {
        const until = Date.now() + INTERVAL * 4;
        while (Date.now() < until);
      });
    }) as typeof ws.ping);
    await sleep(INTERVAL * 10);
    expect(stalled).toBe(true);
    expect(closes()).toBe(0);
  });

  it('sends no pings when the interval is 0', async () => {
    const { closes } = await link(0);
    await hang();
    await sleep(INTERVAL * 5);
    expect(closes()).toBe(0);
  });
});
