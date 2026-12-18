import { afterEach, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import net, { type AddressInfo } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startHost } from '../src/host.js';
import { electRole } from '../src/election.js';
import { loadOrCreateIdentity } from '../src/identity.js';

const UPGRADE =
  'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
  'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n' +
  'Origin: chrome-extension://abc\r\n\r\n';

const within = (p: Promise<unknown>, ms: number): Promise<string> =>
  Promise.race([p.then(() => 'done'), new Promise<string>((r) => setTimeout(() => r('still waiting'), ms))]);

/**
 * #464: a browser that is dialling while the host shuts down must be hung up
 * on. Left unanswered, its WebSocket sits in CONNECTING for minutes, and it
 * does not dial the host that takes the port next.
 */
describe('host: close() while a browser is dialling', () => {
  let dir = '';
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it.each([
    ['whose handshake lands during the shutdown', true],
    ['that has sent nothing yet', false],
  ])('hangs up on a connection %s, and finishes', async (_name, sendsUpgrade) => {
    const el = await electRole({ host: '127.0.0.1', port: 0 });
    if (el.role !== 'host') throw new Error('expected host');
    const { port } = el.server.address() as AddressInfo;
    dir = mkdtempSync(join(tmpdir(), 'fp-host-close-'));
    const host = await startHost({
      httpServer: el.server,
      ownIdentity: await loadOrCreateIdentity('opentable-mcp', dir),
      ownMcpId: 'opentable-mcp:0.9.1:abc1234567890de1',
      ownServerName: 'opentable-mcp',
      ownVersion: '0.9.1',
      ownDomains: ['opentable.com'],
      extensionTrust: { allowNew: false, read: async () => null, write: async () => {} },
    });
    // An attached client makes the WebSocket server's own close take a turn.
    const client = new WebSocket(`ws://127.0.0.1:${port}`);
    client.on('error', () => {});
    await new Promise((r) => client.once('open', r));

    const dialling = net.connect(port, '127.0.0.1');
    dialling.on('error', () => {});
    dialling.resume();
    const hungUp = new Promise((r) => dialling.once('close', r));
    await new Promise((r) => dialling.once('connect', r));
    await new Promise((r) => setTimeout(r, 50)); // accepted by the host

    try {
      const closed = host.close();
      if (sendsUpgrade) dialling.write(UPGRADE);
      expect(await within(hungUp, 2000)).toBe('done');
      expect(await within(closed, 2000)).toBe('done');
    } finally {
      dialling.destroy();
    }
  });
});
