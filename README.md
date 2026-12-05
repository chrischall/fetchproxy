# fetchproxy

> Authenticated `fetch()` from an MCP server, proxied through the user's signed-in browser tab.

[![CI](https://github.com/chrischall/fetchproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/chrischall/fetchproxy/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@fetchproxy/server)](https://www.npmjs.com/package/@fetchproxy/server)
[![license](https://img.shields.io/npm/l/@fetchproxy/server)](LICENSE)

A Node library and a browser extension. MCP servers (`opentable-mcp`, `resy-mcp`, anything similar) embed the library, and the `fpx` CLI wraps it for skills and shell scripts that just need a one-shot authenticated fetch; the user installs the extension ([ContextMint Bridge](https://github.com/nullnet-app/contextmint-bridge)) once. Together they route HTTP requests through a real, signed-in browser tab — so Akamai, Cloudflare Bot Management, and similar bot walls see a real browser, not a Node process.

Tiny on purpose. The protocol exposes two verbs (`fetch`, opt-in `read_cookies`) and a handful of lifecycle frames. No DOM automation, no `eval_js`, no general storage exfiltration — that's outside scope and outside the security budget.

## Why

Consumer reservation/booking platforms — OpenTable, Resy, and friends — front their APIs with Akamai Bot Manager. Node `fetch`, `cycletls`, impersonated `curl`, and even Playwright all hit 403 or a JS interstitial. The only thing the bot wall never blocks is the actual signed-in Chrome tab.

So instead of a bot-evasion arms race, an MCP server can use fetchproxy to ask the user's browser to make the request on its behalf. Real TLS, real cookies, real Akamai-cleared `_abck`. Clean 200s.

## Architecture

```
                       ┌──────────────────────────┐
                       │ Browser extension        │
                       │ (one process, all MCPs)  │
                       └───────────────┬──────────┘
                                       │ ws://127.0.0.1:37149
                                       │  (shared port; concentrator)
                                       │
                          ┌────────────▼────────────┐
                          │ MCP A — host            │
                          │  • bound the WS port    │
                          │  • routes peer frames   │
                          │  • runs own MCP traffic │
                          └─────┬──────────────┬────┘
                                │ local WS     │ local WS
                       ┌────────▼──┐     ┌─────▼──────┐
                       │ MCP B     │     │ MCP C      │
                       │ (peer)    │     │ (peer)     │
                       └───────────┘     └────────────┘
```

Every MCP races `bind(127.0.0.1:37149)` on startup. The first one wins (`role: 'host'`); the rest dial in as peers (`role: 'peer'`). One extension, one port, N MCPs. Frames between each MCP and the extension are AES-256-GCM encrypted end-to-end under a per-session key derived by X25519 ECDH between a fresh **ephemeral** from each side, HKDF-salted with a transcript of the handshake. The long-term Ed25519/X25519 identity on disk at `~/.fetchproxy/identity/<server-name>.json` **authenticates** that exchange and no longer performs it — up to protocol 3 the MCP's half of the ECDH *was* that identity key, so anyone holding it plus a recording decrypted the traffic afterwards, passively and retroactively; since 3.0.0 (protocol 4) they cannot. The host routes; it cannot read or modify peer traffic.

When the extension first sees a new identity it triggers a pair flow: the MCP prints an 8-digit SAS code to stderr and the extension popup shows the same code. The user clicks Approve. Subsequent connections from the same identity skip the prompt. The code commits to that pairing attempt — both identities, both hello nonces and the MCP's session ephemeral — so it is a different number every time.

The pieces (the extension in its own repo):

| Package | What | Lives in |
|---|---|---|
| [`@fetchproxy/server`](packages/server) | Node library MCP authors depend on. Elects host/peer, runs the handshake, exposes `fetch()` + convenience verbs (`get`, `postJson`, `readCookies`, …). | `packages/server/` |
| [`@fetchproxy/protocol`](packages/protocol) | Wire types, validators, crypto wrappers. Shared between server and extension. | `packages/protocol/` |
| [`@fetchproxy/test-helpers`](packages/test-helpers) | Vitest mocks for downstream MCP test suites — drop-in `FetchproxyServer` replacement that captures constructor opts and exposes spy-able verbs. | `packages/test-helpers/` |
| [`@fetchproxy/cli`](packages/cli) | `fpx` — one-shot CLI for the bridge: per-service profiles, authenticated fetch/read/session verbs for skills and shell scripts. | `packages/cli/` |
| ContextMint Bridge | Browser extension. Connects to the WS, runs `fetch(url, { credentials: 'include' })` in the content script (isolated world) of a matching tab — the page MAIN world only for `fetch_in_page` requests (see [SECURITY.md §T-in-page-fetch](docs/SECURITY.md#t-in-page-fetch--fetch_in_page-capability-misuse)) — and returns the response. | [nullnet-app/contextmint-bridge](https://github.com/nullnet-app/contextmint-bridge) |

The extension is its own repo and release line; it depends on `@fetchproxy/protocol` from npm, and the protocol number is the contract between the two halves.

## Install

### Extension

The browser half of the bridge is **ContextMint Bridge**, which lives in its own
repo: [nullnet-app/contextmint-bridge](https://github.com/nullnet-app/contextmint-bridge).
Download it from that repo's
[releases](https://github.com/nullnet-app/contextmint-bridge/releases) (store
listings are coming), or build it from source — the bridge repo's README has
the sideload steps.

> Its Chrome Web Store and App Store (for Safari) listings, once public, carry the name **ContextMint Bridge**; the protocol
> and npm packages are **fetchproxy**. It works with ContextMint and with any
> fetchproxy-based MCP or `fpx` running on your machine.

If you sideloaded the old unpacked **Transporter** build from this repo: remove
it, install ContextMint Bridge, and re-approve each MCP once — the new install
is a new extension identity, so every MCP asks to pair again.

**Which extension pairs with which packages.** The extension versions on its
own release line; what the two halves must agree on is the **protocol number**:

| `@fetchproxy/server` | Protocol | ContextMint Bridge |
|---|---|---|
| **3.x** (3.0.0+) | **4** | any release that speaks protocol 4 |
| 2.x | 3 | — (the old Transporter 2.x sideload) |

There is no cross-protocol pairing and nothing negotiates down. A protocol 3 end
meeting a protocol 4 end is refused at the handshake, in either direction, with
both numbers named. A v4 MCP that finds a v3 extension attached closes the
socket `1002` with

```
protocol version mismatch: this MCP speaks 4, the extension speaks 3
```

and fails the call in progress with the same fact and the remedy —
`update ContextMint Bridge to a release that speaks fetchproxy protocol 4`. The
other way round, a v4 extension answers a v3 MCP `upgrade @fetchproxy/server to >= 3.0.0`
and names it in the popup. A refusal rather than a downgrade is deliberate: a
relay that can rewrite frames can rewrite the version it advertises, so a
negotiated fallback would be the attacker's to pick. See
[`docs/PROTOCOL.md`](docs/PROTOCOL.md) §Versioning for the table of what each
protocol number changed, and §"A refusal, never a negotiation" for the
argument.

**Reload the extension after updating it. This is a requirement, not hygiene.**
Chrome keeps running the bundle it loaded until you press **Reload** on
`chrome://extensions`, so an update that crosses a protocol number leaves a
stale extension speaking the old protocol to MCPs you have just upgraded — and
that pair does not degrade, it stops: every call through the bridge fails at
once with `protocol version mismatch`, and no amount of retrying changes it.

### Node library

In your MCP server:

```sh
npm install @fetchproxy/server
```

`@fetchproxy/protocol` is pulled in transitively. You only need to depend on it directly if you're building your own bridge.

## Pre-release builds

Some MCP changes need to land alongside a not-yet-released fetchproxy version. The canonical example: a cohort migration across the consumer MCPs (`zillow-mcp`, `redfin-mcp`, `compass-mcp`, `homes-mcp`, `onehome-mcp`, `opentable-mcp`, `resy-mcp`, …) that all depend on a new `@fetchproxy/server` feature. Previously each consumer PR worked around this with `npm link` against a local checkout or carefully-mismatched `package.json`/lockfile pins; the structural fix is **pre-release dist-tags**.

### Consuming a pre-release

```sh
npm install @fetchproxy/server@next
```

`@next` always points at the latest published rc (`<base>-rc.<N>`). Once the corresponding `release-please` PR merges and the canonical version publishes to `@latest`, consumer MCPs can drop the `@next` pin in the same PR that bumps to the real version. Until then, CI on consumer PRs goes green against the rc.

The `next` dist-tag is **only** ever ahead of `latest`, never the other way around — installing `@latest` (the default) continues to give you the stable line.

### Cutting an rc (maintainers)

`.github/workflows/release-please-next.yml` is a manual workflow. From the **Actions** tab:

1. Run **release-please-next** (`workflow_dispatch`).
2. `next_version` = the target base version (e.g. `0.10.0`).
3. `rc_number` = `1` for the first rc of that base, increment for each follow-up.
4. Leave `create_git_tag` on (default) unless you're dry-running.

It builds `main` HEAD, rewrites every published package's version to `<base>-rc.<N>` in-memory (never committed back to `main`), syncs cross-package `@fetchproxy/*` caret ranges, and publishes to npm under the `next` dist-tag via the same Trusted-Publisher OIDC trust the canonical `release-please.yml` uses — no `NPM_TOKEN` involved.

The canonical `latest`-channel flow (push to `main` → `release-please.yml` opens a release PR → merging publishes to `@latest`) is unchanged. Pre-releases are a strict addition.

## Quickstart

A minimal MCP shape using `FetchproxyServer`:

```ts
import { FetchproxyServer } from '@fetchproxy/server';

const fp = new FetchproxyServer({
  serverName: 'opentable-mcp',
  version: '0.10.0',
  domains: ['opentable.com'],
});

await fp.listen();
// First run prints the pair code to stderr:
//   fetchproxy pair code: 4829-3176
// Open the extension popup and click Approve.

// Single-domain MCP: `domains[0]` is the implicit base.
const dashboard = await fp.getHtml('/user/dining-dashboard', {
  subdomain: 'www',
});

// JSON shortcuts: postJson stringifies + sets Content-Type, getJson parses.
const result = await fp.postJson('/dapi/fe/gql', {
  operationName: 'Autocomplete',
  variables: { term: 'state of confusion' },
}, { subdomain: 'www' });

await fp.close();
```

The `listen()` call elects host or peer automatically — call it from every MCP that wants to share the bridge.

## Server options

`FetchproxyServerOpts` has three required fields (`serverName`,
`version`, `domains`) and a dozen optional ones — timeouts, retry
delays, keep-alive cadence, declared storage scopes. See the
[`@fetchproxy/server` README's Server options
table](packages/server/README.md#server-options) for defaults and
"when to override" guidance on every field, mirrored by JSDoc on the
`FetchproxyServerOpts` type itself.

## Capabilities

Each MCP declares an opt-in capability set in its hello frame. The extension stores the approved set in its trust record and forces a re-pair if it ever changes.

| Capability | What it lets the MCP do |
|---|---|
| `fetch` (default) | Issue HTTP requests against the user's signed-in tab. Granted to every MCP that pairs. |
| `read_cookies` | Read the cookies named in `cookieKeys` for a declared domain via `chrome.cookies.get`, **including HttpOnly ones such as the login session cookie** (the legacy no-`keys` form returns the tab's non-HttpOnly `document.cookie`). The popup lists the names and warns about session cookies at pair time. |

`fetch` is implied if `capabilities` is omitted. Including anything else is opt-in:

```ts
const fp = new FetchproxyServer({
  serverName: 'creditkarma-mcp',
  version: '0.1.0',
  domains: ['creditkarma.com'],
  capabilities: ['fetch', 'read_cookies'],
});

await fp.listen();
const cookies = await fp.readCookies({ subdomain: 'www' });
// "sid=...; csrf=...; ..."
```

See [`docs/PROTOCOL.md`](docs/PROTOCOL.md) for the wire-level definition and [`docs/SECURITY.md`](docs/SECURITY.md) for the threat model. [`docs/REACHING-AN-API.md`](docs/REACHING-AN-API.md) is the practical companion: which of `viaTab`, `capture_request_header` and `fetch_in_page` a given failure calls for, keyed by the error you actually see.

## Multi-domain MCPs

Most MCPs target a single domain and can rely on the implicit default. If an MCP legitimately needs more than one (e.g. HoneyBook spans `honeybook.com` and `hbsplit.com`), declare them all and pass `{ domain }` explicitly on every call:

```ts
const fp = new FetchproxyServer({
  serverName: 'honeybook-mcp',
  version: '0.1.0',
  domains: ['honeybook.com', 'hbsplit.com'],
});

await fp.listen();
await fp.getJson('/api/v2/me', { domain: 'honeybook.com', subdomain: 'www' });
await fp.postJson('/share', { … },  { domain: 'hbsplit.com',   subdomain: 'www' });
```

Single-domain MCPs may also pass `{ domain }`; it's required only when more than one is declared.

The extension validates each fetch URL against the set: exact-host match, or subdomain of one of the declared entries. Cross-domain fetches fail with `ok: false`.

## Concentrator + end-to-end encryption

One port, N MCPs. The first MCP to call `listen()` binds `127.0.0.1:37149` and becomes the host; later MCPs dial that host as peers. The host routes frames between peers and the extension but cannot read peer traffic — every data frame after the handshake is AES-256-GCM encrypted under a per-session key the host never sees. Identity keys are per-MCP and stable across restarts; the pair record on the extension side is keyed off the identity hash, not the port or the server name.

Override the bind address if you need to:

```ts
new FetchproxyServer({ port: 37150, host: '127.0.0.1', /* … */ });
```

Without an explicit `port`, `FETCHPROXY_WS_PORT` is consulted before the 37149 default:

```bash
FETCHPROXY_WS_PORT=37150 my-mcp
```

`FETCHPROXY_WS_HOST` does the same for `host`, accepting a literal IP address only. It exists for a hosted deployment that runs each MCP in its own network namespace (chrischall/mcp-host's gVisor sandbox), where the relay agent dials the child on a private veth address rather than loopback — not for binding a laptop's concentrator to the network, which would expose the signed-in session to it (SECURITY.md).

This is the only way to move the port for a consumer that never constructs the server itself (`@fetchproxy/bootstrap` builds it inside `bootstrap()`). It carries the same constraint the option does: **on one machine every MCP shares the concentrator**, so set the same value for all of them — an MCP on a port of its own sits there unreachable, because the extension dials one loopback port.

A port *per MCP* is meaningful in exactly one topology, and it is not this one: a hosted deployment where each child is its own concentrator and a relay agent on that machine dials it, with the browser reaching them through a configured remote target rather than loopback (see [Remote bridge targets](#remote-bridge-targets-210) below, and chrischall/mcp-host's `docs/BROWSER-BRIDGE.md`).

An explicit `port` option always wins; an unparseable value is ignored rather than binding something nobody wrote down.

### Who may open the socket

The concentrator answers the extension (which dials with an extension scheme — `chrome-extension://`, `moz-extension://`, `safari-web-extension://`) and other MCPs on this machine (which send no `Origin` header at all). That pair is the whole allowlist. Everything else that a browser could point at the port is a **page**, and every page is refused with 403 — one served from `http://localhost:<port>`, `http://127.0.0.1:<port>` or `http://[::1]:<port>`; one with the opaque `null` origin a sandboxed iframe, an `srcdoc` document or a `file://` page sends; and one on any other scheme, such as a Tauri or Capacitor app's own UI. The local two used to get through, and so did every unrecognised scheme; `docs/SECURITY.md` §T2 says what they could do with it.

If you are developing against the bridge *from* a local page, the one way back is:

```bash
FETCHPROXY_ALLOW_LOCAL_ORIGINS=1 my-mcp
```

which admits `null` and loopback page origins (`localhost`, `127.0.0.1`, `[::1]`) and nothing else — a public origin, and a non-extension scheme, are still refused with it set. It is a development escape: any local page the browser has open can reach the concentrator while it is on, so do not set it on a deployed MCP.

### Remote bridge targets (2.1.0+)

The extension can also dial a configured `wss://` relay, **in addition to** loopback — for an MCP that runs somewhere other than this laptop and still has to issue its requests from inside your signed-in tab. Add one in the popup's **Bridges** section: a URL plus a credential.

What stays true over a relay: every MCP still pairs with a code you confirm, still enforces its declared domains and capabilities, and still holds an AES-256-GCM session key the relay does not have — a concentrator has never been able to read what it routes, remote or not.

What is new is a decision. The MCPs behind a relay are MCPs that relay chose, and each of them can ask your browser to pair. Add a bridge only if you run it. `docs/SECURITY.md` §T-remote-bridge is the full statement, including why the MCP-side identity pin (1.12.0+) has to be in place first.

Loopback is not configurable — no target can remove or repoint it — and each link handshakes, routes and tears down on its own.

## Security

`docs/SECURITY.md` is the full threat model. The headlines:

- **Localhost only.** The WS server binds `127.0.0.1`. Multi-user shared machines are out of scope.
- **Identity-keyed pair prompt.** First connection from a new identity does NOT auto-trust. The popup shows the server name, declared domains, and capability set; the user clicks Approve.
- **End-to-end encryption.** The concentrator host routes by `mcpId` but never decrypts peer traffic.
- **Per-MCP domain allowlist.** Each MCP declares its domains; the extension rejects any fetch outside them.
- **No automation primitives.** No `eval_js`, no `read_storage` (other than the opt-in `read_cookies`), no navigation. The minimum-permission shape is intentional.
- **Honest about the expansion.** fetchproxy DOES expand the local attack surface — Chrome cookies aren't freely readable by every local process, but a trusted fetchproxy MCP can act AS the browser on its declared domains without prompting Keychain. If you don't trust everything else running on your user account, fetchproxy isn't for you.

## Project structure

```
packages/
  protocol/          @fetchproxy/protocol         (npm, public)
  server/            @fetchproxy/server           (npm, public)
  bootstrap/         @fetchproxy/bootstrap        (npm, public)
  cli/               @fetchproxy/cli              (npm, public)
  test-helpers/      @fetchproxy/test-helpers     (npm, public)
docs/
  PROTOCOL.md        wire-format reference
  SECURITY.md        threat model
```

`npm test` runs the full vitest suite across all workspaces. `npm run typecheck` runs tsc-build on all TS workspaces. The browser extension lives in [nullnet-app/contextmint-bridge](https://github.com/nullnet-app/contextmint-bridge).

## License

MIT.
