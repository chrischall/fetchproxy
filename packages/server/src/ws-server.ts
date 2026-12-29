import {
  generateMcpId,
  isIpLiteralHost,
  isPublicSuffix,
  KNOWN_CAPABILITIES,
  undeclaredKeys,
  validateCaptureHeaderDecls,
  assertTabDomains,
  assertCookiePath,
  capabilityUnavailableMessage,
  parseCapabilityUnavailable,
  CAPABILITY_UNAVAILABLE_CODE,
  EXTENSION_FEATURE_FETCH_BASE64,
  MAX_BINARY_RESPONSE_BYTES,
  RESPONSE_TOO_LARGE_CODE,
  isBase64Body,
  parseResponseTooLarge,
} from '@fetchproxy/protocol';
import type {
  Capability,
  CaptureHeaderDecl,
  IndexedDbScopeDecl,
  DomSelectorDecl,
  DomListSelectorDecl,
  GraphqlOpDeclaration,
  StoragePointerDecl,
  InnerFrame,
  InnerRequest,
  FetchInit,
  ReadCookiesInitV3,
  DownloadResult,
  ExtensionFeature,
  Platform,
} from '@fetchproxy/protocol';
import {
  missingFeatureFor,
  unavailableCapabilityFor,
  type ExtensionSessionInfo,
} from './session-info.js';
import { electRole } from './election.js';
import { startHost, type HostHandle } from './host.js';
import { startPeer, type PeerHandle } from './peer.js';
import { loadOrCreateIdentity, type Identity } from './identity.js';
import {
  allowNewExtensionIdentity,
  fileExtensionTrust,
  TRUST_NEW_EXTENSION_ENV,
  type ExtensionTrustPort,
} from './extension-trust.js';
import { EXTENSION_PINS_ENV, resolveExtensionPinsMode } from './extension-pins.js';
import { classifyFetchError, type FetchErrorKind } from './error-kind.js';
import { classifyBridgeError, type BridgeError } from './classify-bridge-error.js';
import { isIP } from 'node:net';

/**
 * The `FETCHPROXY_WS_PORT` fallback for `FetchproxyServerOpts.port`.
 *
 * Returns `undefined` — not the default — for anything that is not a usable
 * TCP port, so a typo falls through to 37149 and the concentrator election
 * behaves exactly as it did before the variable was set. Refusing to bind at
 * all would turn a stray environment variable into a dead bridge, and
 * coercing (`parseInt('37150abc')`) would bind a port the operator did not
 * write down.
 */
function envWsPort(): number | undefined {
  const raw = process.env.FETCHPROXY_WS_PORT;
  if (raw === undefined || raw.trim() === '') return undefined;
  if (!/^\d+$/.test(raw.trim())) return undefined;
  const port = Number(raw.trim());
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
  return port;
}

/**
 * The `FETCHPROXY_WS_HOST` fallback for `FetchproxyServerOpts.host`.
 *
 * Honours a literal IP address and nothing else. A hostname — `localhost`
 * included — is ignored, not resolved: the bind would then land on whatever
 * the resolver answered, which is an address the operator did not write down
 * and one that can differ between the child and the thing dialling it
 * (`localhost` is `::1` on one stack and `127.0.0.1` on the next). As with
 * `envWsPort`, `undefined` — not the default — is returned for anything
 * unusable, so a stray or mistyped variable falls through to `127.0.0.1` and
 * the concentrator binds exactly where it always has, rather than refusing
 * to bind (a dead bridge) or binding something it was never asked for.
 *
 * The variable exists for ONE topology, and the `host` docblock says which:
 * a sandboxed hosted child whose 127.0.0.1 is unreachable from outside its
 * own network namespace. It is not a knob for a laptop.
 */
function envWsHost(): string | undefined {
  const raw = process.env.FETCHPROXY_WS_HOST;
  if (raw === undefined) return undefined;
  const host = raw.trim();
  if (host === '' || isIP(host) === 0) return undefined;
  return host;
}

export interface FetchproxyServerOpts {
  /**
   * Localhost TCP port the concentrator binds to. The first MCP to call
   * a verb races the bind; if it wins it becomes the `'host'` and the
   * extension dials this port. Subsequent MCPs that lose the race
   * become `'peer'` and tunnel through the existing host on the same
   * port. The browser extension's connect target is hard-coded to the
   * default in its manifest, so you should only override this for
   * local development or test isolation — production MCPs all need to
   * share one port for the concentrator to work.
   *
   * Omitted, the `FETCHPROXY_WS_PORT` environment variable is consulted
   * before the default. It exists for consumers that never see this option at
   * all — `@fetchproxy/bootstrap` constructs the server itself — and it moves
   * the port the same way this option does, with the same constraint: on one
   * machine every MCP shares the concentrator, so the value has to be the SAME
   * for all of them or the ones that differ sit unreachable on a port nothing
   * dials.
   *
   * The one place a port PER MCP is meaningful is a hosted deployment, where
   * the thing dialling a child is a relay agent on the same machine rather
   * than the browser (chrischall/mcp-host, docs/BROWSER-BRIDGE.md): each child
   * is its own concentrator on its own port, and the browser reaches them
   * through a configured remote target instead of loopback. That is a
   * different topology, not a way to run several concentrators on a laptop.
   *
   * An explicit value here is a decision made in code and beats the
   * environment.
   *
   * @default `FETCHPROXY_WS_PORT`, else 37149
   */
  port?: number;
  /**
   * Interface the concentrator binds. Keep this on a loopback address —
   * fetchproxy's threat model assumes single-user, single-host trust
   * (docs/SECURITY.md §Local trust boundary); binding a public address
   * exposes the bridge, and via it the user's signed-in cookies, to the
   * network. On a laptop the only reasons to override it are a test setup
   * that needs a non-`127.0.0.1` loopback alias.
   *
   * The ONE topology where a non-loopback bind is correct is a hosted
   * deployment that sandboxes each child (chrischall/mcp-host on gVisor,
   * docs/BROWSER-BRIDGE.md). There every child has its own network
   * namespace, so a concentrator on 127.0.0.1 is a loopback nobody outside
   * the sandbox can reach, and the runner's relay agent dials the child at
   * the sandbox end of a veth pair (`10.200.<slot>.2`) instead. That address
   * is private to a /30 whose other end is the runner, so the trust scope is
   * the same "a process on this host" that 127.0.0.1 states and the
   * reasoning in `extension-trust.ts` is unchanged — the fence moved, the
   * population inside it did not.
   *
   * Omitted, the `FETCHPROXY_WS_HOST` environment variable is consulted
   * before the default, for the same consumer `FETCHPROXY_WS_PORT` serves:
   * `@fetchproxy/bootstrap` constructs the server itself and never sees this
   * option. Only a literal IP address (v4 or v6) is honoured; a hostname,
   * `localhost` or an empty value is ignored and the default applies, so a
   * typo cannot turn into a dead bridge or a bind on something the operator
   * did not write down. An explicit value here is a decision made in code
   * and beats the environment.
   *
   * @default `FETCHPROXY_WS_HOST`, else '127.0.0.1'
   * @see https://github.com/chrischall/fetchproxy/blob/main/docs/SECURITY.md
   */
  host?: string;
  /**
   * Stable identifier for this MCP — typically the npm package name
   * (`'opentable-mcp'`, `'honeybook-mcp'`). Surfaced in three places:
   * the extension UI's pair popup, the identity-key filename
   * (`~/.fetchproxy/identity/<serverName>.json`), and the computed
   * `mcpId`. Changing it after first pair means the user re-pairs
   * (different identity file path) — pick a name and keep it. No
   * default; required.
   */
  serverName: string;
  /**
   * Your MCP's package version (`'0.10.0'`). Surfaced in the pair popup
   * alongside `serverName` so the user can see what they're approving.
   * Pure label — does not gate any behavior in the bridge or the
   * extension. No default; required.
   */
  version: string;
  /**
   * Trust boundary. Non-empty array of hostnames. The extension refuses
   * any fetch outside these domains (or any subdomain of them).
   * Pair-code trust is keyed off the MCP's cryptographic identity together
   * with this set.
   *
   * Single-domain ergonomics: with `domains: ['opentable.com']`, all
   * convenience-method calls default to `https://opentable.com` and
   * `{ subdomain: 'www' }` targets `https://www.opentable.com`.
   *
   * Multi-domain MCPs (e.g. `domains: ['honeybook.com', 'hbsplit.com']`)
   * must specify `{ domain: 'honeybook.com' }` on every per-call request
   * so the resolver knows which base to use.
   *
   * No default; required. Changing the set after first pair forces the
   * user to re-approve in the extension popup with a diff UI.
   */
  domains: string[];
  /**
   * Optional non-empty subset of `domains` the extension should keep a tab
   * open on; absent means every declared domain. For a domain declared only
   * to capture traffic another site's tab generates. Grants nothing, and
   * changing it does not force a re-pair.
   */
  tabDomains?: string[];
  /**
   * Optional non-empty list of inner-verb capabilities this MCP wants
   * to use. Defaults to `['fetch']`. Including `'read_cookies'` unlocks
   * `FetchproxyServer.readCookies()` but surfaces a warning in the pair
   * popup — only declare it if the MCP genuinely needs a cookie snapshot.
   * Changing the set after a pair forces the user to re-approve.
   */
  capabilities?: Capability[];
  /**
   * 0.3.0+: declared cookie names the MCP is allowed to read via
   * `readCookies({ keys })`. Each call's `keys` is checked subset-of this
   * list at the call site (gate #1); the extension re-checks against the
   * pair-approved trust record (gate #2). Empty/absent means cookie
   * reads with explicit keys are not permitted — back-compat
   * `readCookies()` without `keys` arg still works.
   */
  cookieKeys?: string[];
  /** 0.3.0+: declared localStorage keys for `readLocalStorage`. */
  localStorageKeys?: string[];
  /** 0.3.0+: declared sessionStorage keys for `readSessionStorage`. */
  sessionStorageKeys?: string[];
  /** 0.3.0+: declared (host, path?, headerName) tuples for `captureRequestHeader`. */
  captureHeaders?: CaptureHeaderDecl[];
  /**
   * 0.4.0+: declared IndexedDB scopes for `readIndexedDb()`. Each
   * entry is `{ origin, database, store, keys }`. Per-call requests
   * must subset-match a declared scope.
   */
  indexedDbScopes?: IndexedDbScopeDecl[];
  /**
   * 0.4.0+: declared JSON-pointer extractions over localStorage
   * values. Each entry `{ key, jsonPointer }` binds an existing
   * `localStorageKeys` entry to a pointer. Per-call `readLocalStorage`
   * requests must use a declared pair.
   */
  localStoragePointers?: StoragePointerDecl[];
  /** 0.4.0+: same shape against sessionStorage. */
  sessionStoragePointers?: StoragePointerDecl[];
  /**
   * 1.4.0+: declared DOM selectors for `readDom()`. Each entry is
   * `{ name, selector, attribute? }`. Per-call requests reference these
   * by `name` (subset-match). Reads a value from the matched tab's DOM
   * (isolated-world `querySelector`), e.g. a Cloudflare Turnstile token
   * a page writes into a hidden input that a POST body must carry.
   */
  domSelectors?: DomSelectorDecl[];
  /**
   * 3.1.0+: declared REPEATED DOM selectors for `readDomList()`. Each entry
   * is `{ name, itemSelector, fields, maxItems? }`. Per-call requests
   * reference one entry by `name`. Reads a list from the matched tab's DOM
   * (isolated-world `querySelectorAll(itemSelector)`, then each declared
   * field resolved per matched item) — `read_dom`'s single `querySelector`
   * widened to a repeated structure, e.g. a chat's currently-rendered
   * messages.
   */
  domListSelectors?: DomListSelectorDecl[];
  /**
   * 1.x+: declared GraphQL operations for `graphqlQuery()`. Each entry
   * is `{ name, operationName }`. Requires `'graphql'` in `capabilities`.
   * Per-call `graphqlQuery` requests reference these by `name`
   * (subset-match). The extension resolves `name` → `operationName` →
   * the live DocumentNode the page's Apollo client already observed, then
   * invokes `client.query(...)` in the page's MAIN world — the same path
   * the site itself uses, so per-request bot telemetry (Akamai etc.) runs
   * automatically. Empty/absent ⇒ no GraphQL operations permitted even if
   * `'graphql'` is declared.
   */
  graphqlOps?: GraphqlOpDeclaration[];
  /**
   * Override the on-disk directory that holds this MCP's long-term
   * identity keypair (`<identityDir>/<serverName>.json`, mode 0600).
   * The identity is what makes pair trust survive restarts; rotating
   * it forces the user to re-pair. Override for tests (point at a
   * tmpdir) or for sandboxed deployments where `$HOME` isn't writable.
   * Production MCPs running as the user should leave this alone.
   *
   * @default '~/.fetchproxy/identity/'
   */
  identityDir?: string;
  /**
   * Where this MCP's pin on the EXTENSION's identity is kept, when that must
   * not be the identity directory.
   *
   * The pin has always been written beside the identity, and on a laptop that
   * is right. It stops being right when a host PROVISIONS the identity: it
   * writes `<identityDir>/<serverName>.json` so every child presents one
   * identity to the extension, and mounts that directory read-only. The
   * identity is read there; the pin is the one file this package writes, and a
   * failed write is not fatal — it is logged and the MCP trusts on first use
   * again next boot, which is the pin closing nothing at all. Point this at a
   * writable directory that persists and the two lifetimes stop fighting.
   *
   * Falls back to `FETCHPROXY_TRUST_DIR` (an absolute path only) and then to
   * `identityDir`, so a deployment that sets neither is byte for byte where it
   * has always been.
   *
   * @default `identityDir`
   */
  trustDir?: string;
  /**
   * 1.12.0+ (#208): accept an extension identity that is NOT the one this MCP
   * pinned, replacing the pin with it.
   *
   * The MCP commits to the first extension that completes a handshake and
   * refuses a different one afterwards — the mirror of the extension's own
   * `trustedMcps`. A legitimate re-install mints a new identity, so there has
   * to be a way to say "yes, that new browser is mine": this is it.
   *
   * Leave it undefined and the `FETCHPROXY_TRUST_NEW_EXTENSION=1` environment
   * variable answers instead, which is the only lever that reaches an MCP
   * whose source you are not editing. Setting it explicitly wins over the
   * environment in both directions.
   *
   * @default false (or the environment variable, when unset)
   */
  allowNewExtensionIdentity?: boolean;
  /**
   * A3: `'managed'` — accept only the extensions a HOST lists in
   * `<trustDir>/<serverName>.extension-pins.json`, read on every handshake,
   * instead of pinning the first extension to complete one.
   *
   * For a hosting provider that knows which browsers belong to an account:
   * no child ever trusts on first use, and a second confirmed browser works
   * without an operator. In managed mode nothing is ever written, a missing
   * or malformed file refuses every extension, and
   * `allowNewExtensionIdentity` / `FETCHPROXY_TRUST_NEW_EXTENSION` are
   * ignored. The file format is `parseExtensionPins`'s.
   *
   * Leave it undefined and `FETCHPROXY_EXTENSION_PINS=managed` answers
   * instead. Either one saying managed is enough; neither can turn the other
   * off.
   *
   * @default first-use (or the environment variable, when set)
   */
  extensionPins?: 'managed';
  /**
   * 1.12.0+ (#208): when this MCP is a PEER rather than the concentrator,
   * refuse to open a session unless the concentrator forwards the extension's
   * identity so it can be verified and pinned.
   *
   * A peer only sees what the concentrator relays, and concentrators before
   * 1.12.0 relay no identity at all. Because the port election picks the
   * concentrator arbitrarily, defaulting this to `true` would break a
   * mixed-version fleet at random, so the default warns loudly instead. Set it
   * where the concentrator is not simply another MCP on the same laptop.
   *
   * @default false
   */
  requireExtensionIdentity?: boolean;
  /**
   * 0.4.0+: invoked once on receipt of the extension hello, with the
   * joint pair code derived from `SHA256(mcpPub || extPub)`. Used by
   * MCPs that need to surface the code on stderr or similar for the
   * user to verify against the browser popup. Optional — fetch-only
   * MCPs that don't need to print can omit it. (Off by default.)
   *
   * Override when the MCP host runs in an environment where the user
   * can't see stdout/stderr by default (e.g. Claude Desktop), so the
   * code can be surfaced via an MCP logging notification or similar
   * out-of-band channel.
   */
  onPairCode?: (code: string) => void;
  /**
   * 0.8.0+: per-request timeout (ms) for `fetch()`. The bridge has
   * no native timeout, so without this a frozen tab / dropped
   * extension would hang the call indefinitely. When the timer fires,
   * `fetch()` returns `{ ok: false, kind: 'timeout', error: '…' }`
   * (back-compat result shape); convenience methods (`get`/`post`/
   * `request` etc.) throw `FetchproxyTimeoutError`.
   *
   * Override to tighten for latency-sensitive call sites (e.g. interactive
   * tool calls where the user is waiting), or loosen for endpoints
   * known to be slow (large file downloads, long-running search). Pass
   * `0` to opt back into the legacy hang-forever behavior.
   *
   * @default 30_000
   * @see https://github.com/chrischall/fetchproxy/issues/58
   */
  fetchTimeoutMs?: number;
  /**
   * 3.0.0+ (#237): how much longer than a verb's OWN `timeoutMs` this server
   * waits for the reply to that verb. See `VERB_DEADLINE_GRACE_MS`.
   *
   * **You should not need this.** It exists because the round trip is not the
   * library's to know: the default assumes the extension is a browser on the
   * same machine, and a HOSTED bridge relays through a Worker and a socket on
   * somebody's laptop, which is a different number. A deployment that sees
   * transport timeouts on verbs whose extension-side window had not expired is
   * the case this is for.
   *
   * It does NOT reintroduce the coupling #237 removed. Raising this lengthens
   * only the reply grace on verbs the caller gave a `timeoutMs`, never the
   * deadline on ordinary fetches and storage reads — which is precisely what
   * raising `fetchTimeoutMs` did, and why that remedy was unusable.
   *
   * @default 15_000
   */
  verbDeadlineGraceMs?: number;
  /**
   * 0.8.0+: delay (ms) before the one-shot retry on the SW-eviction
   * cold-start symptom. `captureRequestHeader()` revives on
   * `content_script_unreachable`; `fetch()` revives on that AND on a
   * server-side `timeout` (#90 — a fully-cold worker often surfaces the
   * first post-idle `fetch()` as a `timeout` while Chrome is still
   * spinning the SW up). Chrome MV3 evicts extension service workers
   * after ~30s idle; this gives Chrome a moment to wake the SW on the
   * next inbound frame. The default `2_000` is the same value the
   * realty/dining cohort had been hand-rolling in their transport
   * adapters.
   *
   * Override to lengthen for slow machines where 2s isn't enough for
   * the SW to wake, or shorten if the caller is willing to surface
   * the bridge-down error sooner. On retry-exhaustion, convenience
   * methods + capture throw `FetchproxyBridgeDownError` (or
   * `FetchproxyTimeoutError` when the cold-start was a timeout) with
   * `retryAttempted: true`. Pass `0` to disable the retry entirely
   * (errors surface on the first attempt with `retryAttempted: false`).
   *
   * @default 2_000
   * @see https://github.com/chrischall/fetchproxy/issues/58
   * @see https://github.com/chrischall/fetchproxy/issues/90
   */
  bridgeReviveDelayMs?: number;
  /**
   * Server-initiated keep-alive ping interval (ms). The bridge fires
   * a no-op `{ type: 'ping' }` inner frame to the extension every
   * `keepAliveIntervalMs` while a request is in flight, and while the
   * MCP has been active (fetch / capture success or failure, or
   * `markActive()`) within `keepAliveMaxIdleMs`. The extension responds with `pong`, which
   * resets Chrome's MV3 service-worker idle timer (any frame in/out
   * resets it).
   *
   * Comfortably under Chrome's ~30s eviction threshold. Override only
   * if you've measured a specific eviction pattern that needs a
   * different cadence. Set to `0` to disable (no pings).
   *
   * The extension-side `chrome.alarms` keepalive still runs
   * independently; this is the belt-and-braces server-initiated arm
   * that addresses the round-3 #23 feedback (alarm-only was
   * insufficient because the alarm doesn't re-arm while the SW is
   * evicted).
   *
   * @default 20_000 (since #90 — tightened from the 0.10.0 default of
   *   25_000, which left too little margin under Chrome's ~30s eviction
   *   window and still lost the cold-start race; 25_000 itself was the
   *   round-3 #71 cohort value promoted from off-by-default)
   * @see https://github.com/chrischall/fetchproxy/issues/67
   * @see https://github.com/chrischall/fetchproxy/issues/71
   * @see https://github.com/chrischall/fetchproxy/issues/90
   */
  keepAliveIntervalMs?: number;
  /**
   * 0.8.1+: how long after the most-recent user-visible activity
   * (fetch / capture success or failure, or `markActive()`) to keep
   * firing keep-alive pings. Paired with `keepAliveIntervalMs` —
   * without an idle gate, a long-running but dormant MCP would ping
   * forever and waste the SW's wake-budget on nothing.
   *
   * Override to lengthen for MCPs whose user-visible activity is
   * spread across long gaps (e.g. multi-step workflows where the user
   * thinks for a while between tool calls). Has no effect when
   * `keepAliveIntervalMs` is `0`.
   *
   * @default 300_000 (5 minutes)
   * @see https://github.com/chrischall/fetchproxy/issues/67
   */
  keepAliveMaxIdleMs?: number;
}

/**
 * The successful arm of the `fetch()` discriminated union. Any
 * upstream HTTP status (2xx, 3xx, 4xx, 5xx) returns this shape —
 * `ok: true` means "the bridge delivered a response", not "the
 * upstream returned 2xx". Inspect `status` for HTTP-level success.
 */
export interface FetchResult {
  /** Discriminator for the union with `FetchResultError`. */
  ok: true;
  /** Upstream HTTP status code (any 1xx-5xx). */
  status: number;
  /** Final URL after redirects, as observed by the browser. */
  url: string;
  /**
   * Raw response body as a UTF-8 string — or, when `bodyEncoding` is
   * `'base64'`, the body's bytes as standard padded base64.
   */
  body: string;
  /**
   * #460: `'base64'` only on the answer to a `responseType: 'base64'`
   * request, from an extension that honoured it. Absent on a text answer.
   * `requestBytes()` decodes it for you and refuses an answer without it.
   */
  bodyEncoding?: 'base64';
  /** #460: on a binary answer, the relayed response headers (lower-cased). */
  headers?: Record<string, string>;
  /**
   * 0.8.0+: true when the server's lazy-revive retry path actually
   * fired for this call (a `content_script_unreachable` first attempt —
   * or, since 0.11.0+/#90, a cold-start `timeout` first attempt —
   * followed by a successful retry). False on the no-retry path.
   * Always populated by the server in 0.8.0+; declared optional in the
   * type so downstream test code that constructs envelope literals
   * directly stays back-compat without code changes.
   */
  retryAttempted?: boolean;
}

/**
 * The failure arm of the `fetch()` discriminated union. Only returned
 * when the bridge itself failed to deliver the request (no signed-in
 * tab, extension offline, transport timeout, etc.) — upstream HTTP
 * errors come back as `FetchResult` with a non-2xx `status`. The
 * convenience methods (`request`/`get`/`post`/…) translate this into
 * a typed throwable via `_typedErrorFor`.
 */
export interface FetchResultError {
  /** Discriminator for the union with `FetchResult`. */
  ok: false;
  /** Human-readable error string from the bridge or extension. */
  error: string;
  /**
   * Derived categorization of `error` so downstream MCPs can branch
   * on a small discriminated set rather than grep'ing strings. Always
   * populated by the server in 0.4.3+. The raw `error` string remains
   * the source of truth — `kind` is additive guidance.
   */
  kind: FetchErrorKind;
  /**
   * 0.8.0+: true when the server's lazy-revive retry path actually
   * fired AND the retry also failed. False otherwise (retry was
   * disabled, or this isn't a cold-start symptom so retry didn't
   * apply). The retry arms on a `content_script_unreachable` failure
   * or — since 0.11.0+/#90 — a cold-start `timeout`. Always populated
   * by the server in 0.8.0+; declared optional in the type so
   * downstream test code that constructs envelope literals directly
   * stays back-compat.
   */
  retryAttempted?: boolean;
  /**
   * 0.8.0+: actual elapsed milliseconds when `kind === 'timeout'`
   * (the timer firing wins the race). Populated only for the timeout
   * arm; undefined for other failure kinds.
   */
  elapsedMs?: number;
  /**
   * B-BUG-13: when `kind === 'session_not_ready'`, the error the local send
   * threw (e.g. `FetchproxySessionNotReadyError`, with its `hint` and
   * `pairCode`). `request()` and the verb shortcuts rethrow it unchanged.
   * #418: also set when `kind === 'capability_unavailable'` was decided
   * locally — the `FetchproxyCapabilityUnavailableError` it threw.
   * #460: and when `kind === 'extension_update_required'` — the
   * `FetchproxyExtensionUpdateRequiredError` it threw.
   */
  cause?: unknown;
  /**
   * #460: the extension's machine-readable `code`, when its refusal carried
   * one (`'capability_unavailable'`, `'response_too_large'`). Additive; the
   * `error` string stays the source of truth.
   */
  code?: string;
}

/**
 * #460: what `requestBytes()` / `getBytes()` resolve with — a response whose
 * body came through the bridge as BYTES, intact.
 */
export interface BinaryResponse {
  /** Upstream HTTP status code. */
  status: number;
  /** Final URL after redirects, as the extension observed it. Inside the declared domains. */
  url: string;
  /**
   * The relayed response headers, lower-cased, each present only when the
   * response carried it: `content-type`, `content-length`,
   * `content-disposition`. Check them before trusting the body.
   */
  headers: Record<string, string>;
  /** The response body, byte for byte. At most `MAX_BINARY_RESPONSE_BYTES`. */
  bytes: Uint8Array;
}

/**
 * #460: options for `requestBytes()` / `getBytes()`. `request()`'s options
 * minus the two that select a TAB: a binary fetch runs from the extension's
 * background worker, not a page, so `inPage` cannot apply and `viaTab` would
 * name a relay that is never used.
 */
export type BinaryRequestOpts = Omit<RequestOpts, 'inPage' | 'viaTab'>;

/**
 * Public response shape returned by the convenience helpers
 * (`get`/`post`/`request`/…). Strictly the success path — these
 * methods throw `FetchproxyHttpError` / `FetchproxyProtocolError`
 * on failure rather than returning a discriminated union.
 */
export interface HttpResponse {
  /** Upstream HTTP status code (any 1xx-5xx). */
  status: number;
  /** Raw response body as a UTF-8 string. */
  body: string;
  /** Final URL after redirects, as observed by the browser. */
  url: string;
}

/**
 * Options accepted by `request()` and the verb helpers. `subdomain`
 * controls per-call which host within the declared domain to target;
 * `domain` picks which base domain (only meaningful when the MCP
 * declared more than one):
 *
 *   fp.get('/path')                                          → https://${domains[0]}/path
 *   fp.get('/path', { subdomain: 'www' })                    → https://www.${domains[0]}/path
 *   fp.get('/path', { domain: 'b.com', subdomain: 'api' })   → https://api.b.com/path
 *
 * `subdomain` must be a single DNS label (or dot-separated labels)
 * without any URL scheme, path, or slashes.
 * `domain` must exactly equal one of the entries in
 * `FetchproxyServerOpts.domains`.
 */
export interface RequestOpts {
  /**
   * Per-call HTTP request headers. Merged into the outbound request
   * verbatim. JSON shortcuts add `Content-Type: application/json`
   * unless the caller already provided one. Off by default.
   */
  headers?: Record<string, string>;
  /**
   * Raw request body as a string. The bridge does not transform it —
   * `JSON.stringify` your own object if you're not using the JSON
   * shortcuts. Off by default (no body sent).
   */
  body?: string;
  /**
   * If provided, throws `FetchproxyHttpError` when the response status
   * does not match. A number is matched exactly; an array means "must be in this set".
   * Off by default — the caller inspects `response.status` themselves.
   */
  expectStatus?: number | number[];
  /**
   * Optional subdomain label(s) to prepend to the chosen base domain.
   * E.g. with base `'opentable.com'`, `subdomain: 'www'` builds the
   * URL against `https://www.opentable.com`. May be a single label
   * (`'www'`) or dot-separated labels (`'auth.api'`). Off by default
   * (uses the apex domain).
   */
  subdomain?: string;
  /**
   * Optional base domain selector for multi-domain MCPs. Must match one
   * of the entries in `FetchproxyServerOpts.domains` exactly. Required
   * on every per-call request when the MCP declared multiple domains;
   * may be omitted when only one domain is declared (the lone entry
   * becomes the implicit default).
   */
  domain?: string;
  /**
   * 1.12.0+: the tab to relay this request through, when it isn't the one the
   * request's own host would imply.
   *
   * By default the relay tab is `https://{host-of-the-request}/`, which is
   * right for app hosts — routing `photos.x.com` through a `www.x.com` tab
   * would be wrong. But it assumes every host CAN have a tab, and API hosts
   * cannot.
   *
   * The mechanism is worth knowing, because the extension's own advice for
   * this failure ("refresh the page to inject the content script") cannot
   * work. An API host typically 404s at `/`, so Chrome renders its OWN
   * document at `chrome-error://chromewebdata/` — and Chrome never injects
   * content scripts into `chrome-error://` pages, `<all_urls>` match or not.
   * `chrome.tabs.query` still reports the tab's URL as the requested https
   * one, which is why the failure reads "1 URL match, none responded": the URL
   * matches, the document behind it cannot host a relay, and no amount of
   * reloading changes that.
   *
   * Meanwhile the signed-in `www.example.com` tab can issue that cross-origin
   * fetch perfectly well — which is exactly what the site's own web app does.
   *
   * Naming the relay explicitly keeps the safe default intact while unblocking
   * that case. The value is matched against open tabs by prefix, so
   * `https://www.example.com/` accepts any page on the host and a deeper path
   * pins one specific page.
   *
   * Must be inside the declared `domains`: this widens which tab performs the
   * fetch, never which origins are reachable. The request URL is unaffected.
   */
  viaTab?: string;

  /**
   * Run this request inside the tab's MAIN world rather than the extension's
   * isolated one, for the requests the isolated world cannot make — a fetch
   * the site's own service worker or a page-global interceptor has to see.
   *
   * Requires the `fetch_in_page` capability; the extension refuses it
   * otherwise. Threaded here, and not only on the low-level `fetch(init)`,
   * because reaching for that to set one flag gives up everything `request()`
   * adds: the resolved URL's `assertUrlInDomains` guard, `expectStatus`, and
   * the typed error conversion.
   */
  inPage?: boolean;
  /**
   * Send the page's cookies with this request. Default `'include'`, which is
   * what every fetch did unconditionally before 2.9.2.
   *
   * `'omit'` is the only way to reach a host that answers
   * `Access-Control-Allow-Origin: *`, because CORS refuses a wildcard to a
   * credentialed cross-origin request (chrischall/fetchproxy#324). It sends
   * no cookies, so it is for public endpoints — an authenticated call that
   * silently became anonymous is the failure this option must never cause,
   * which is why nothing downgrades automatically.
   */
  credentials?: 'include' | 'omit';
  /**
   * Re-send this request once after a transport TIMEOUT (the MV3
   * service-worker cold-start retry). A timeout only means the reply has not
   * arrived — the extension may already have run the request — so by default
   * only idempotent methods (GET/HEAD/OPTIONS) are re-sent. Set `true` for a
   * write you know is safe to repeat; set `false` to stop a read from being
   * retried. A request that never reached a tab (`content_script_unreachable`)
   * is retried for every method regardless.
   */
  retryOnTimeout?: boolean;
}

/**
 * Options accepted by JSON/HTML shortcuts (`getJson`/`postJson`/
 * `getHtml`/`get`/`delete`/…) — body is provided positionally so it
 * isn't part of this options object. Otherwise identical to
 * `RequestOpts`.
 */
export interface BodylessRequestOpts {
  /** Same as `RequestOpts.headers`. */
  headers?: Record<string, string>;
  /** Same as `RequestOpts.expectStatus`. */
  expectStatus?: number | number[];
  /** Same as `RequestOpts.subdomain`. */
  subdomain?: string;
  /** Same as `RequestOpts.domain`. */
  domain?: string;
  /** Same as `RequestOpts.viaTab`. */
  viaTab?: string;
  /** Same as `RequestOpts.inPage`. */
  inPage?: boolean;
  /** Same as `RequestOpts.credentials`. */
  credentials?: 'include' | 'omit';
  /** Same as `RequestOpts.retryOnTimeout`. */
  retryOnTimeout?: boolean;
}

/**
 * Thrown when the fetchproxy bridge itself failed to relay the request
 * (e.g. no signed-in tab, extension offline, transport error).
 */
export class FetchproxyProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FetchproxyProtocolError';
  }
}

/**
 * Thrown when the upstream HTTP response did not match an explicit
 * `expectStatus`. Carries the full response so the caller can inspect
 * status / body / url.
 */
export class FetchproxyHttpError extends Error {
  constructor(
    public readonly response: HttpResponse,
    message?: string,
  ) {
    super(message ?? `HTTP ${response.status} on ${response.url}`);
    this.name = 'FetchproxyHttpError';
  }
}

/**
 * 0.8.0+: thrown when the extension's MV3 service worker is
 * unreachable. Subclass of `FetchproxyProtocolError` so callers
 * already catching the parent still match.
 *
 * `retryAttempted: true` means the server's one-shot lazy-revive
 * retry (`bridgeReviveDelayMs`) already burned and the SW is still
 * down. `false` means the retry was disabled (`bridgeReviveDelayMs`
 * unset / 0), so the user could enable it for next time.
 */
export class FetchproxyBridgeDownError extends FetchproxyProtocolError {
  readonly originalError: string;
  readonly retryAttempted: boolean;
  readonly op: 'fetch' | 'capture_request_header' | 'capture_redirect' | 'download';
  readonly url?: string;
  /** 0.8.0+: bridge role at throw time; `null` if listen() hadn't bound yet. */
  readonly role: 'host' | 'peer' | null;
  /** 0.8.0+: bridge port at throw time (the same port `listen()` bound to). */
  readonly port: number;
  readonly hint: string;

  constructor(args: {
    originalError: string;
    retryAttempted?: boolean;
    op?: 'fetch' | 'capture_request_header' | 'capture_redirect' | 'download';
    url?: string;
    role?: 'host' | 'peer' | null;
    port?: number;
  }) {
    const retryAttempted = args.retryAttempted ?? false;
    const op = args.op ?? 'fetch';
    const retryClause = retryAttempted
      ? `Server already burned a one-shot lazy-revive retry; SW is still down. `
      : `Server lazy-revive retry was disabled (bridgeReviveDelayMs unset/0). `;
    const hint =
      `ContextMint Bridge's service worker is not responding ` +
      `("${args.originalError}"). Chrome evicts extension service ` +
      `workers after ~30s idle by default. ${retryClause}` +
      // #90 (P1-1): the real fix per the error's own diagnostic
      // (content_script_unreachable = a matched tab with no loaded
      // content script) is having a loaded, signed-in tab for that
      // domain — NOT clicking the toolbar icon (which doesn't inject a
      // content script into pre-existing tabs). Make the guidance match.
      `Make sure a tab for this domain is open, fully loaded, and ` +
      `signed in (the bridge fetches through that tab) — then retry. ` +
      `If it keeps happening, reload the extension from ` +
      `chrome://extensions and reload the tab.`;
    super(
      `fetchproxy bridge down during ${op}${args.url ? ` (${args.url})` : ''}. ${hint}`,
    );
    this.name = 'FetchproxyBridgeDownError';
    this.originalError = args.originalError;
    this.retryAttempted = retryAttempted;
    this.op = op;
    if (args.url !== undefined) this.url = args.url;
    this.role = args.role ?? null;
    this.port = args.port ?? 0;
    this.hint = hint;
  }
}

/**
 * 1.12.0+: a protocol error that knows its own remedy.
 *
 * Every consumer that re-wraps bridge errors — the CLI, `@fetchproxy/bootstrap`
 * callers, MCPs with their own auth copy — needs to answer "and what do I do
 * about it?". Answering per-consumer is how the guidance goes missing, and
 * answering per-subclass is how consumers end up branching on
 * `instanceof FetchproxyScopeError` and inheriting blanket advice for
 * everything else (the bug behind #204).
 *
 * So the shape lives here: catch `FetchproxyHintedError`, render
 * `originalError — hint`, and every present and future hinted error renders
 * correctly without a new branch.
 */
export class FetchproxyHintedError extends FetchproxyProtocolError {
  /** The extension's raw rejection, unmodified. */
  readonly originalError: string;
  /** What the user should actually do, in prose. */
  readonly hint: string;

  constructor(originalError: string, hint: string) {
    super(`${originalError} — ${hint}`);
    this.name = 'FetchproxyHintedError';
    this.originalError = originalError;
    this.hint = hint;
  }
}

/**
 * 1.10.0+: the extension rejected a request because its declared scope no
 * longer covers what was asked for (gate #2).
 *
 * The extension gates on the scope approved at pair time, so any MCP that
 * widens its declarations — adding a cookie key, a DOM selector, a GraphQL op
 * — is refused until the user re-approves. That is a routine event, not a
 * fault, and it has exactly one remedy.
 *
 * Typed with a `.hint` because the remedy used to be unreachable in practice.
 * The CLI knew how to explain it, but MCPs consume the bridge through
 * `@fetchproxy/bootstrap`, catch failures, and re-wrap them in their own
 * message — so users saw a bare "cookie keys not in declared set: X" bolted
 * onto unrelated auth-config copy, with no mention of re-pairing. Putting the
 * guidance on the error itself means every consumer can surface it the way
 * they already surface {@link FetchproxyBridgeDownError.hint}.
 */
export class FetchproxyScopeError extends FetchproxyHintedError {
  constructor(originalError: string) {
    super(
      originalError,
      'the declared scope changed since you paired, so the extension is ' +
        'refusing the request. Revoke this MCP in the ContextMint Bridge extension ' +
        'popup, then re-run — you will be asked to approve the new scope. ' +
        'This is not a version problem and does not need an update.',
    );
    this.name = 'FetchproxyScopeError';
  }
}

/**
 * 1.12.0+: no browser tab is open on the host the request needed.
 *
 * Typed for the same reason as {@link FetchproxyScopeError}: untyped, the
 * rejection is a plain `FetchproxyProtocolError`, `classifyBridgeError`
 * (which dispatches on type, not message) calls it `protocol`, and every
 * consumer's blanket protocol advice lands on it. In the CLI that advice was
 * "extension/server version mismatch — update both", so a user whose versions
 * were entirely current got sent to update them (#204).
 *
 * Deliberately NOT applied to two sibling wordings that share its prefix. The
 * "matched a tab, but its content script never answered" one has a different
 * remedy — refresh the page rather than open one — and the extension's own
 * message already spells it out, so retyping it here would staple
 * contradictory advice onto it. The "one is still opening" one belongs to
 * {@link FetchproxyTabOpeningError} below.
 */
export class FetchproxyNoTabError extends FetchproxyHintedError {
  constructor(originalError: string) {
    super(
      originalError,
      'open a tab on that host and sign in, then re-run. This is not a ' +
        'version problem and does not need an update.',
    );
    this.name = 'FetchproxyNoTabError';
  }
}

/**
 * 2.6.0+: the extension is opening a tab for that host right now (#291).
 *
 * `ensureDomainTab` opens one relay tab per declared domain at server-hello
 * and does not await the page load, so an MCP's first request routinely
 * arrives before the tab exists. The extension now waits on its own open
 * before answering; this error is what survives that wait — the open was still
 * in flight when the budget ran out.
 *
 * Typed apart from {@link FetchproxyNoTabError} because the remedies are
 * opposites. "Open a tab on that host" asks the person to do the thing the
 * extension is already doing, and it is wrong in the way that costs the most:
 * three identical calls in a row produced this rejection, then a transport
 * failure, then a 69 KB success, and the advice on the first one pointed away
 * from the retry that fixed it.
 *
 * The rejection still starts `no tab matching `, so a server OLDER than the
 * extension keeps classifying it in the no-tab family. That skew is the normal
 * state of a browser add-on the person updates on their own schedule, and
 * landing there is merely unhelpful, where losing the prefix would land it in
 * the blanket "extension/server version mismatch" advice of #204.
 */
export class FetchproxyTabOpeningError extends FetchproxyHintedError {
  constructor(originalError: string) {
    super(
      originalError,
      'the extension is opening that tab now — retry in a few seconds. You do ' +
        'not need to open one yourself, and this is not a version problem.',
    );
    this.name = 'FetchproxyTabOpeningError';
  }
}

/**
 * 2.10.0+: the extension waited for something that never arrived (#342).
 *
 * `capture_request_header`, `capture_redirect` and `download` all answer
 * `{ ok: false, error: 'timeout' }` when their window closes with nothing
 * matched (protocol `frames.ts`). That is the ORDINARY outcome against an idle
 * tab, not a fault — measured on resy-mcp, where the capture leg times out on
 * every unattended mint and the fallback does the work.
 *
 * It is typed for the reason the scope and no-tab errors are: an untyped
 * `'timeout'` falls through to a plain `FetchproxyProtocolError`, every
 * consumer classifies that as `protocol`, and the blanket protocol remedy is
 * "extension/server version mismatch — update both". So the most common miss
 * in the system told users to go update software that was working.
 */
export class FetchproxyWaitedError extends FetchproxyHintedError {
  constructor(originalError: string, op?: WaitedOp) {
    super(originalError, waitedHint(op));
    this.name = 'FetchproxyWaitedError';
  }
}

/**
 * #418: THIS BROWSER cannot serve the capability a verb needs.
 *
 * The extension found, by runtime API detection, that the capability is
 * missing here (Safari has no `chrome.downloads`, for one) and granted the MCP
 * the rest. Thrown two ways, with the same fields:
 *
 * - locally, with no round trip, when the verb's capability is on the
 *   session's `unavailableCapabilities` (`bridgeHealth().session`);
 * - from the wire, by {@link protocolErrorFrom}, when the extension answers
 *   with `code: 'capability_unavailable'` or the fixed wording
 *   `capability "<cap>" is not available in this browser (<platform>)`.
 *
 * Hinted for the reason every sibling is: untyped, it lands in the `protocol`
 * bucket and inherits the CLI's blanket "version mismatch" remedy. And kept
 * apart from `capability_denied`, whose remedy — declare the capability —
 * blames the MCP's code for something no code change can fix.
 */
export class FetchproxyCapabilityUnavailableError extends FetchproxyHintedError {
  /** The capability the browser cannot serve (`graphql` for a `graphql_query`). */
  readonly capability: string;
  /** The browser, when known (`'safari'`); `null` when the extension did not say. */
  readonly platform: string | null;

  constructor(originalError: string, info: { capability: string; platform: string | null }) {
    const where = info.platform ? `this browser (${info.platform})` : 'this browser';
    super(
      originalError,
      `${where} cannot serve the "${info.capability}" capability — ContextMint Bridge ` +
        `checked for the browser API it needs and it is missing. The rest of this MCP ` +
        `still works here. Nothing is wrong with the MCP's code or your pairing, and ` +
        `neither updating nor re-approving will change it: use this tool from a browser ` +
        `that provides the API (for example Chrome).`,
    );
    this.name = 'FetchproxyCapabilityUnavailableError';
    this.capability = info.capability;
    this.platform = info.platform;
  }
}

/**
 * #460: the paired extension cannot serve a mode this request needs — today a
 * binary fetch (`requestBytes()` / `responseType: 'base64'`) to a ContextMint
 * Bridge build that predates it.
 *
 * Thrown two ways, with the same fields:
 *
 * - locally, with no round trip, when the extension's hello did not list the
 *   feature (`bridgeHealth().session.features`);
 * - on the answer, when the extension replied to a binary request WITHOUT the
 *   `bodyEncoding: 'base64'` marker — an older build that ignored the field
 *   and answered in text. That text is never decoded as bytes.
 *
 * Hinted because the remedy is specific and is NOT the MCP's to make: update
 * the browser extension. Not a pairing problem, not a scope problem.
 */
export class FetchproxyExtensionUpdateRequiredError extends FetchproxyHintedError {
  /** The feature the extension lacks (`'fetch_base64'`). */
  readonly feature: string;

  constructor(originalError: string, info: { feature: string }) {
    super(
      originalError,
      `this MCP needs the browser extension to support "${info.feature}" (binary ` +
        `downloads through the bridge), and the ContextMint Bridge build it is paired ` +
        `with does not. Update ContextMint Bridge (Chrome Web Store / App Store, or ` +
        `rebuild a sideloaded copy and reload it), then retry. Nothing is wrong with ` +
        `the MCP or your pairing, and re-pairing will not change it.`,
    );
    this.name = 'FetchproxyExtensionUpdateRequiredError';
    this.feature = info.feature;
  }
}

/**
 * #460: the extension refused a binary body over its size cap
 * (`MAX_BINARY_RESPONSE_BYTES`), either before reading it (`content-length`
 * over the cap) or part-way through (no length, or one that lied).
 *
 * Mapped from the wire `code: 'response_too_large'` or the fixed wording
 * `responseTooLargeMessage()`. Hinted for the reason its siblings are: untyped,
 * it would fall into the CLI's blanket "version mismatch" advice.
 */
export class FetchproxyResponseTooLargeError extends FetchproxyHintedError {
  /** The cap the extension enforced, in bytes, when it said; else `null`. */
  readonly limitBytes: number | null;
  /** The response's `content-length`, when the refusal came from it; else `null`. */
  readonly declaredBytes: number | null;

  constructor(originalError: string, info: { limitBytes: number | null; declaredBytes: number | null }) {
    const cap = info.limitBytes ?? MAX_BINARY_RESPONSE_BYTES;
    super(
      originalError,
      `the file is larger than the ${cap}-byte cap one bridge response can carry, so the ` +
        `extension refused it rather than send a frame the bridge cannot deliver. This is ` +
        `not a version or pairing problem: fetch a smaller rendition if the site offers ` +
        `one, or download it directly in the browser.`,
    );
    this.name = 'FetchproxyResponseTooLargeError';
    this.limitBytes = info.limitBytes;
    this.declaredBytes = info.declaredBytes;
  }
}

/** Which wait timed out, so the hint can name what would have ended it. */
export type WaitedOp = 'capture' | 'capture_redirect' | 'download';

function waitedHint(op?: WaitedOp): string {
  const tail =
    ' This is not a version problem and does not need an update.';
  if (op === 'capture' || op === 'capture_redirect') {
    return (
      'nothing matched before the window closed. Is a tab open on the declared ' +
      'domain and signed in? The wait resolves on the NEXT matching request the ' +
      'PAGE makes, so an idle tab times out however long you wait — interact with ' +
      'the page, or raise the window.' + tail
    );
  }
  if (op === 'download') {
    return (
      'the download did not finish before the window closed. Is a tab open on the ' +
      'declared domain and signed in, and is the file still transferring?' + tail
    );
  }
  return (
    'the extension waited and nothing arrived. Is a tab open on the declared ' +
    'domain and signed in?' + tail
  );
}

/**
 * Every gate-#2 rejection wording, in one place.
 *
 * Matching on "not in declared" rather than enumerating buckets is deliberate:
 * there are nine distinct phrasings (cookie / {local,session}Storage keys /
 * storage pointer / IndexedDB keys / read_dom names / captureHeaders /
 * indexedDbScopes / graphqlOps), and enumerating them is precisely how the
 * first cut of the CLI fix missed five of them.
 */
const SCOPE_REJECTION = /not in declared/;

/**
 * "Nothing is open on that host."
 *
 * The negative lookahead keeps the sibling wording out: `no tab matching <url>
 * has the fetchproxy content script loaded …` means a tab DID match but never
 * answered, which is fixed by refreshing the page, not by opening one. Both
 * start `no tab matching `, so matching that prefix alone would give the
 * unreachable-content-script case advice that cannot fix it.
 */
const NO_TAB_REJECTION = /no tab matching (?!.*(content script loaded|one is still opening))/;

/**
 * "A tab for that host is arriving; wait for it."
 *
 * Its own marker rather than a shape teased out of the sentence: the wording
 * is prose the extension may reword, and the whole family shares the `no tab
 * matching ` prefix, so the thing worth matching is the clause that says which
 * of the three states this is.
 */
const TAB_OPENING_REJECTION = /no tab matching .*one is still opening/;

/**
 * Build the right error for an extension rejection.
 *
 * Use this instead of `new FetchproxyProtocolError(err)` at every site that
 * turns an `ok:false` response into a throw, so rejections that know their own
 * remedy cannot silently lose it again at one forgotten call site.
 */
export function protocolErrorFrom(
  error: string,
  /**
   * The wait this rejection came from, when the caller knows it. Only read for
   * a `'timeout'`, so every existing call site keeps its behaviour by omitting
   * it.
   */
  op?: WaitedOp,
  /**
   * #418: the rest of the `ok:false` response, when the caller has it — its
   * machine-readable `code` and op echo. Omitted by every older call site.
   */
  response?: { code?: string; op?: string },
): FetchproxyProtocolError {
  // #418: first, because it is the most specific thing the extension can say
  // and neither its code nor its fixed wording overlaps the patterns below.
  const unavailable = parseCapabilityUnavailable(error);
  if (unavailable !== null || response?.code === CAPABILITY_UNAVAILABLE_CODE) {
    const fromOp =
      response?.op === 'graphql_query' ? 'graphql' : (response?.op ?? 'unknown');
    return new FetchproxyCapabilityUnavailableError(error, {
      capability: unavailable?.capability ?? fromOp,
      platform: unavailable?.platform ?? null,
    });
  }
  // #460: a binary body over the cap, recognised by its code (what a later
  // extension may rely on after rewording) or by the fixed wording.
  const tooLarge = parseResponseTooLarge(error);
  if (tooLarge !== null || response?.code === RESPONSE_TOO_LARGE_CODE) {
    return new FetchproxyResponseTooLargeError(error, {
      limitBytes: tooLarge?.limitBytes ?? null,
      declaredBytes: tooLarge?.declaredBytes ?? null,
    });
  }
  // Exact, not a substring: 'timeout' is the extension's whole rejection for a
  // closed window. A message that merely CONTAINS the word is some other
  // failure describing itself, and stealing it would be the mis-hint this
  // branch exists to remove, pointed the other way.
  if (error === 'timeout') return new FetchproxyWaitedError(error, op);
  if (SCOPE_REJECTION.test(error)) return new FetchproxyScopeError(error);
  // Before the no-tab check as well as excluded from it. The lookahead is what
  // makes the two independent; the order is what keeps a future edit to either
  // pattern from silently making them overlap again.
  if (TAB_OPENING_REJECTION.test(error)) return new FetchproxyTabOpeningError(error);
  if (NO_TAB_REJECTION.test(error)) return new FetchproxyNoTabError(error);
  return new FetchproxyProtocolError(error);
}

/**
 * How much longer than a verb's OWN `timeoutMs` this server waits for the
 * reply to that verb (#237).
 *
 * The waiting verbs — `captureRequestHeader`, `captureRedirect`, `download` —
 * forward `timeoutMs` to the extension, which runs its own timer on it and
 * then ANSWERS: the header never arrived, the redirect never fired, the
 * download stalled. That answer is the useful one. For the caller to receive
 * it, this server has to still be waiting when it arrives, so its deadline
 * must outlast the extension's by enough to cover a round trip.
 *
 * Until #237 it did not. The server's only deadline was `fetchTimeoutMs`, so
 * a call asking for MORE was cut off at the transport bound and the caller got
 * "the bridge did not respond" — a timeout about the transport — instead of
 * the extension's reason. Where the two numbers were EQUAL, the race decided
 * which, and a 30s capture window on a 30s transport lost the extension's
 * rejection about half the time.
 *
 * The remedy the old error message prescribed was to raise `fetchTimeoutMs`,
 * and that is what made it unusable: `fetchTimeoutMs` bounds EVERY verb, so
 * buying a longer capture window also lengthened the deadline on ordinary
 * fetches and storage reads. A consumer that exposes its request timeout as a
 * setting could not pay that price — `alltrails-mcp` declaring a 30s window
 * would have turned a configured 12345ms request timeout into 45000ms, a 3.6x
 * lengthening of every request in the MCP to fix the message on one verb.
 *
 * Four callers reached the same hand-rolled shape independently before this
 * moved here: `resy-mcp`'s `BRIDGE_DEADLINE_MS`, the `fpx` CLI's
 * `bridgeDeadlineFor`, `@chrischall/mcp-utils`'s `captureWindowMs`, and
 * `onehome-mcp`, which asked for 120s and silently got 30s. It is the
 * library's to compute, not theirs to remember.
 */
export const VERB_DEADLINE_GRACE_MS = 15_000;

/**
 * The deadline for ONE verb call: its own `timeoutMs` plus the grace above,
 * never shorter than the transport's `fetchTimeoutMs`.
 *
 * The floor is what keeps this from being a tightening: the answer is never
 * SHORTER than `fetchTimeoutMs`, so nothing that arrives in time today starts
 * being cut off.
 *
 * Note which calls it actually binds. A window far below the transport bound
 * keeps that bound — `verbDeadlineMs(30_000, 1_000)` is 30_000, because the
 * extension's own timer fires first anyway. But a window merely NEAR it does
 * not: `verbDeadlineMs(30_000, 20_000)` is 35_000, since 20s plus the grace
 * exceeds 30s. That is the rule working rather than an exception to it — a 20s
 * window on a 30s transport is exactly the near-tie the grace exists for, and
 * the band `transport - grace < requested < transport` is where it bites.
 *
 * No ceiling. A ceiling here is what #237 is about: the per-call timeout IS
 * the caller's statement of how long this verb may wait, and a verb that
 * cannot be told to wait is a verb whose caller must lengthen every other
 * verb to compensate.
 */
export function verbDeadlineMs(
  transportMs: number,
  requestedMs: number | undefined,
  graceMs: number = VERB_DEADLINE_GRACE_MS,
): number {
  if (requestedMs === undefined) return transportMs;
  return Math.max(requestedMs + graceMs, transportMs);
}

/**
 * 0.8.0+: thrown by convenience methods when `fetchTimeoutMs` fires.
 * The lower-level `fetch()` returns `{ ok: false, kind: 'timeout' }`
 * instead (back-compat with its result-envelope shape). Subclass of
 * `FetchproxyProtocolError` so existing callers still match.
 *
 * `retryAttempted: true` (0.11.0+, #90/#91) means the server's one-shot
 * lazy-revive retry (`bridgeReviveDelayMs`) treated this timeout as the
 * SW-eviction cold-start symptom, warmed the worker, and the retry also
 * timed out. `false` means the retry was disabled
 * (`bridgeReviveDelayMs` unset / 0), so the timeout surfaced on the
 * first attempt. Mirrors `FetchproxyBridgeDownError.retryAttempted` so
 * callers can branch identically across both throwable kinds.
 */
export class FetchproxyTimeoutError extends FetchproxyProtocolError {
  readonly url: string;
  readonly timeoutMs: number;
  /** 0.8.0+: bridge role at throw time; `null` if listen() hadn't bound yet. */
  readonly role: 'host' | 'peer' | null;
  /** 0.8.0+: bridge port at throw time. */
  readonly port: number;
  /** 0.8.0+: actual elapsed milliseconds when the timer won the race. */
  readonly elapsedMs: number;
  /**
   * 0.11.0+ (#90/#91): true when the server's lazy-revive retry path
   * fired for this timeout (a cold-start `timeout` symptom followed by
   * a warm-and-retry that also timed out). False when the retry was
   * disabled (`bridgeReviveDelayMs` unset/0) so the timeout surfaced on
   * the first attempt.
   */
  readonly retryAttempted: boolean;

  /**
   * 2.4.2+ (#277): what the CALL asked for, whenever it asked for anything.
   *
   * Until #237 this was recorded only when the call asked for MORE than the
   * deadline, because asking for more is what the cap silently ignored. The
   * cap is gone — the call's own `timeoutMs` now GOVERNS its deadline
   * (`verbDeadlineMs`) — so the interesting case inverted: a timeout here
   * means the bridge did not answer within the window the CALLER chose, and
   * the message says which number that was and where it came from.
   */
  readonly requestedTimeoutMs: number | null;

  /**
   * B-BUG-1: whether re-sending this request is safe. A timeout only means
   * the reply did not arrive in time — the extension may already have run the
   * request in the tab — so this is `false` for a non-idempotent `fetch`
   * (anything but GET/HEAD/OPTIONS) the caller did not mark `retryOnTimeout`,
   * for `download` and `writeCookies`, and for `graphqlQuery` unless the
   * caller marked it `retryOnTimeout` (a declared operation may be a
   * mutation). `retryOnceOnTimeout` honours it. Defaults to `true` (the read
   * verbs).
   */
  readonly retrySafe: boolean;

  constructor(args: {
    url: string;
    timeoutMs: number;
    role?: 'host' | 'peer' | null;
    port?: number;
    elapsedMs?: number;
    retryAttempted?: boolean;
    requestedTimeoutMs?: number;
    /** See `retrySafe`. Defaults to `true`. */
    retrySafe?: boolean;
    /**
     * The reply grace actually applied to this call (`verbDeadlineGraceMs`,
     * defaulting to `VERB_DEADLINE_GRACE_MS`). Passed rather than read off the
     * module constant so the message cannot quote a number this server was not
     * configured with.
     */
    graceMs?: number;
  }) {
    // Say where the deadline CAME FROM, and only when the caller is the one who
    // set it — naming a number the caller did not choose is noise, and noise in
    // an error is how a reader learns to skim it. The old branch fired when the
    // call asked for MORE than the deadline, to explain a cap; #237 removed the
    // cap, so that condition can no longer hold and the explanation it carried
    // ("raise fetchTimeoutMs on the transport to wait longer") would now send a
    // reader to lengthen every other verb for nothing.
    // EQUALS, not "greater than". `verbDeadlineMs` floors the deadline at the
    // transport bound, so a call asking for LESS keeps the transport's number —
    // and a `>` test would then describe that deadline as the caller's value
    // plus the grace, which is a sentence naming a total the deadline is not.
    const graceMs = args.graceMs ?? VERB_DEADLINE_GRACE_MS;
    const callerChose =
      args.requestedTimeoutMs !== undefined &&
      args.timeoutMs === args.requestedTimeoutMs + graceMs;
    const base =
      `fetchproxy: ${args.url} did not respond within ${args.timeoutMs}ms` +
        (callerChose
          ? ` — the ${args.requestedTimeoutMs}ms this call asked for, plus ${graceMs}ms` +
            " for the reply to reach this server. The extension runs its own timer on the value you passed," +
            ' so a window that is genuinely too short reports what did not happen rather than this.'
          : '');
    super(args.retrySafe === false ? withNotResentNote(base) : base);
    this.name = 'FetchproxyTimeoutError';
    this.url = args.url;
    this.timeoutMs = args.timeoutMs;
    this.role = args.role ?? null;
    this.port = args.port ?? 0;
    this.elapsedMs = args.elapsedMs ?? args.timeoutMs;
    this.retryAttempted = args.retryAttempted ?? false;
    this.requestedTimeoutMs = args.requestedTimeoutMs ?? null;
    this.retrySafe = args.retrySafe ?? true;
  }
}

/**
 * Audit #928: appended to every timeout that was deliberately NOT re-sent
 * (`retrySafe: false`). "did not respond" alone reads as "nothing happened,
 * try again" to the model reading a tool error, which then re-issues the very
 * write B-BUG-1 stopped the library from repeating. Same words as the
 * host-loss rejection in `recoverFromHostLoss`.
 */
export const TIMEOUT_NOT_RESENT_NOTE =
  'It was not re-sent because it may already have run in the browser — check before retrying.';

/** Append {@link TIMEOUT_NOT_RESENT_NOTE} as its own sentence. */
export function withNotResentNote(message: string): string {
  return `${message}${message.endsWith('.') ? ' ' : '. '}${TIMEOUT_NOT_RESENT_NOTE}`;
}

/**
 * 0.8.0+: snapshot of the bridge's process-wide freshness counters,
 * returned by `FetchproxyServer.bridgeHealth()`. Downstream MCPs use
 * this to power their `healthcheck` tools without re-tracking the
 * same counters in their transport adapters.
 */
/**
 * 2.5.0: where this bridge's link to the extension stands, so a healthcheck
 * can name the missing leg instead of showing a bare timeout. In precedence
 * order:
 *
 * - `'not_listening'`          — `listen()` never ran (or the peer link dropped).
 * - `'linked'`                 — a session key exists; calls can be sealed.
 * - `'pair_pending'`           — the extension is waiting on the user to approve
 *                                `pairCode` in the popup.
 * - `'extension_disconnected'` — the port is bound but no extension is attached
 *                                (host: no socket; peer: the host has relayed no
 *                                extension hello).
 * - `'no_session'`             — the extension is attached and this bridge's
 *                                hello went out, but neither a ready nor a
 *                                pair-pending has come back. The hello was
 *                                dropped somewhere between here and the popup.
 */
export interface BridgeSessionState {
  state: 'not_listening' | 'linked' | 'pair_pending' | 'extension_disconnected' | 'no_session';
  /** The pair code awaiting approval, when `state` is `'pair_pending'`. */
  pairCode: string | null;
  /** Whether an extension is known to be attached (see `state` for the peer caveat). */
  extensionConnected: boolean;
  /**
   * #418: capabilities the browser behind the CURRENT session said it cannot
   * serve — known names only, sorted. Empty when nothing is linked, when the
   * extension predates #418, or when nothing is missing. A verb needing one of
   * these is refused locally with `FetchproxyCapabilityUnavailableError`.
   * Advisory: the extension hello is unsigned (docs/SECURITY.md
   * §T-unavailable-caps).
   */
  unavailableCapabilities: Capability[];
  /**
   * #460: optional behaviours the extension behind the CURRENT session said it
   * supports — known names only, sorted. `['fetch_base64']` means
   * `requestBytes()` will be served. Empty when nothing is linked or the
   * extension predates #460. Advisory, like `unavailableCapabilities`.
   */
  features: ExtensionFeature[];
  /** #418: the browser behind the current session (`'chrome'`, `'safari'`, …), or `null` when unlinked. */
  platform: Platform | null;
}

export interface BridgeHealth {
  /** Bridge role at snapshot time; `null` if `listen()` never connected. */
  role: 'host' | 'peer' | null;
  /** Localhost port the bridge is bound to (matches `FetchproxyServerOpts.port`). */
  port: number;
  /**
   * 2.2.0+: address the bridge is bound to (matches `FetchproxyServerOpts.host`
   * after the `FETCHPROXY_WS_HOST` fallback). `'127.0.0.1'` everywhere but a
   * sandboxed hosted child, where a healthcheck that shows only the port
   * cannot tell "bound where the relay dials" from "bound on a loopback
   * nothing outside the sandbox can reach".
   */
  host: string;
  /** 0.8.0+: server version this bridge was constructed with. */
  serverVersion: string;
  /**
   * 0.8.0+: resolved per-request timeout (ms). Reflects either the
   * constructor override or the 0.8.0+ default of 30_000. Surfaced
   * so cohort healthcheck tools don't need a local
   * `DEFAULT_FETCH_TIMEOUT_MS` constant that risks drifting from the
   * server when defaults move. `0` means the caller explicitly opted
   * back into the legacy hang-forever behavior.
   *
   * @default 30_000
   * @see https://github.com/chrischall/fetchproxy/issues/58
   * @see https://github.com/chrischall/fetchproxy/issues/82
   */
  fetchTimeoutMs: number;
  /**
   * 0.8.0+: resolved lazy-revive delay after `content_script_unreachable`
   * (ms). Reflects either the constructor override or the 0.8.0+ default
   * of 2_000. Surfaced for the same drift-avoidance reason as
   * `fetchTimeoutMs`. `0` means the caller explicitly opted out of the
   * one-shot retry.
   *
   * @default 2_000
   * @see https://github.com/chrischall/fetchproxy/issues/58
   * @see https://github.com/chrischall/fetchproxy/issues/82
   */
  bridgeReviveDelayMs: number;
  /**
   * Wall-clock timestamp of the most recent user-visible `fetch()` /
   * capture success. Null until the first success lands.
   */
  lastSuccessAt: number | null;
  /**
   * Wall-clock timestamp of the most recent user-visible `fetch()` /
   * capture failure (any kind). Null until the first failure lands.
   */
  lastFailureAt: number | null;
  /**
   * `${kind}: ${error}` string from the most recent failure — handy
   * for surfacing the latest reason in a healthcheck tool. Null until
   * the first failure lands.
   */
  lastFailureReason: string | null;
  /**
   * Failures since the last success. Resets to 0 on any success. Use
   * as a "soft degraded" signal in a healthcheck tool.
   */
  consecutiveFailures: number;
  /**
   * 0.8.0+ (#23 ask 4): wall-clock timestamp of the most recent
   * inner frame received from the extension (regardless of whether
   * it was a success or error for the calling MCP). Distinct from
   * `lastSuccessAt`/`lastFailureAt`, which track *user-visible*
   * fetch outcomes — `lastExtensionMessageAt` is "is the extension
   * still answering?" liveness. Null until the first frame arrives.
   */
  lastExtensionMessageAt: number | null;
  /** 2.5.0: the extension link — see {@link BridgeSessionState}. */
  session: BridgeSessionState;
  /**
   * 0.10.0+ (#73): keep-alive observability surface for downstream
   * healthcheck tools. `enabled` mirrors the `> 0` interval guard;
   * `intervalMs` / `maxIdleMs` are the resolved option values (20_000
   * / 300_000 by default, since #90 tightened the interval from 25_000);
   * `lastPingAt` / `totalPings` track timer
   * activity (monotonic, never reset); `idleSinceMs` is the elapsed
   * time since `lastActiveAt`, or null if no activity has been recorded.
   */
  keepAlive: {
    enabled: boolean;
    intervalMs: number;
    maxIdleMs: number;
    lastPingAt: number | null;
    totalPings: number;
    idleSinceMs: number | null;
  };
  /**
   * 0.10.0+ (#73): MV3 SW-eviction observability. `lazyReviveAttempts`
   * increments when the lazy-revive retry path fires (one-shot on the
   * cold-start symptom — `content_script_unreachable`, or a `fetch()`
   * `timeout` as of #90); `lazyReviveSuccesses` increments when the
   * post-revive retry actually succeeds. `lastEvictionDetectedAt`
   * stamps the most recent time we observed a cold-start symptom (the
   * canonical sign of Chrome having evicted the SW between bursts) —
   * overwritten on each detection, so it reflects the latest eviction,
   * not the first.
   */
  swEviction: {
    lazyReviveAttempts: number;
    lazyReviveSuccesses: number;
    lastEvictionDetectedAt: number | null;
  };
}

/**
 * 0.11.0+: the typed result of `FetchproxyServer.runProbe()`. The
 * transport half of the healthcheck loop zillow/redfin/homes had been
 * duplicating verbatim in `src/tools/healthcheck.ts` — run a probe
 * fetch, measure elapsed ms, classify any error, and project
 * `bridgeHealth()` into a `bridge` sub-object.
 *
 * The tool registration + the site-specific hint text STAY in the
 * consumer — `runProbe` only does probe execution + classification +
 * the bridge projection, so each MCP keeps its own `${Site} redirecting
 * on login` phrasing.
 */
export interface BridgeProbeResult {
  /** True iff the probe `fetchFn` resolved without throwing. */
  ok: boolean;
  /** Wall-clock milliseconds the probe `fetchFn` took (success or failure). */
  elapsed_ms: number;
  /**
   * Snake-cased projection of `bridgeHealth()` — the subset cohort
   * healthcheck tools surface. Read after the probe so the freshness
   * counters reflect this very round-trip.
   */
  bridge: {
    role: 'host' | 'peer' | null;
    port: number;
    server_version: string;
    fetch_timeout_ms: number;
    last_success_at: number | null;
    last_failure_at: number | null;
    last_failure_reason: string | null;
    consecutive_failures: number;
    /** 2.5.0: `BridgeHealth.session.state`. */
    session_state: BridgeSessionState['state'];
    /** 2.5.0: `BridgeHealth.session.pairCode`. */
    pending_pair_code: string | null;
    /** 2.5.0: `BridgeHealth.session.extensionConnected`. */
    extension_connected: boolean;
    /** 2.5.0: `BridgeHealth.lastExtensionMessageAt` (epoch ms), projected here so consumers stop lifting it separately. */
    last_extension_message_at: number | null;
    /** #418: `BridgeHealth.session.unavailableCapabilities`. */
    unavailable_capabilities: Capability[];
    /** #418: `BridgeHealth.session.platform`. */
    platform: Platform | null;
  };
  /**
   * Present only when `ok` is false. `kind` is `classifyBridgeError`'s
   * verdict over the thrown error (`'timeout' | 'bridge_down' | 'http' |
   * 'protocol' | 'other'`); `message` is the error's message (or its
   * `String()` for a non-Error throw).
   */
  error?: {
    kind: BridgeError;
    message: string;
  };
}

/** Single DNS label or dot-separated labels (no scheme, no path). */
const SUBDOMAIN_LABEL_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i;

/**
 * Normalize an optional cookie path for the `read_cookies` frame.
 *
 * `chrome.cookies.get({ url, name })` matches the cookie's `Path` attribute
 * against the URL's path, so a cookie set with `Path=/campus` is invisible to a
 * read aimed at the origin root. Sites that scope their session cookie to an
 * app context — Tomcat does this by default — were unreadable, and the miss was
 * indistinguishable from "user is signed out". (#198)
 */
function normalizeCookiePath(path?: string): string | undefined {
  if (path === undefined || path === '') return undefined;
  // Deliberately NO auto-prepending of a leading slash. An earlier draft did
  // that as a convenience and it opened a hole: `https://evil.example.com/`
  // became `/https://evil.example.com`, which then satisfies the guard and
  // would be appended to a URL. Requiring an absolute path means there is ONE
  // rule, shared with the wire, and nothing to disagree about.
  //
  // Running the wire guard rather than a copy also matters for the failure
  // mode: anything the server lets through that `validateInnerFrame` refuses
  // is dropped by the extension without a reply, so the caller waits out a 30s
  // timeout instead of seeing an error naming the bad input.
  const trimmed = path.endsWith('/') && path !== '/' ? path.slice(0, -1) : path;
  try {
    assertCookiePath(trimmed, 'path');
  } catch (e) {
    throw new Error(
      `FetchproxyServer: ${e instanceof Error ? e.message : String(e)} (got ${JSON.stringify(path)})`,
    );
  }
  return trimmed;
}

function assertSubdomainLabel(label: string): void {
  if (!SUBDOMAIN_LABEL_RE.test(label)) {
    throw new Error(
      `FetchproxyServer: subdomain must be a DNS label like "www" or "api" (or dot-separated like "auth.api"), got ${JSON.stringify(label)}`,
    );
  }
}

/**
 * Verify that a request URL's hostname is one of the declared `domains`
 * or a subdomain of one of them. Used on every resolved request URL —
 * guards against an absolute URL being passed that escapes the declared
 * domain set.
 */
/**
 * `RequestOpts.expectStatus`: throw `FetchproxyHttpError` when the status is
 * not the one (or one of the ones) asked for. `asHttp` supplies the
 * `HttpResponse` the error carries, for a response that is not one.
 */
function assertExpectedStatus(
  response: { status: number; url: string },
  expected: number | number[] | undefined,
  asHttp: () => HttpResponse = () => response as HttpResponse,
): void {
  if (expected === undefined) return;
  const matched = Array.isArray(expected)
    ? expected.includes(response.status)
    : response.status === expected;
  if (!matched) throw new FetchproxyHttpError(asHttp());
}

function assertUrlInDomains(field: string, url: string, domains: readonly string[]): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`FetchproxyServer: ${field} is not a valid URL: ${JSON.stringify(url)}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(
      `FetchproxyServer: ${field} must be http(s), got ${parsed.protocol} (${url})`,
    );
  }
  const host = parsed.hostname.toLowerCase();
  for (const d of domains) {
    const expected = d.toLowerCase();
    if (host === expected || host.endsWith('.' + expected)) return;
  }
  const declared = domains.map((d) => JSON.stringify(d)).join(', ');
  throw new Error(
    `FetchproxyServer: ${field} host "${host}" is outside declared domains [${declared}] — must be one of them or a subdomain`,
  );
}

interface ResolvedOpts {
  port: number;
  host: string;
  serverName: string;
  version: string;
  domains: string[];
  capabilities: Capability[];
  cookieKeys: string[];
  localStorageKeys: string[];
  sessionStorageKeys: string[];
  captureHeaders: CaptureHeaderDecl[];
  indexedDbScopes: IndexedDbScopeDecl[];
  localStoragePointers: StoragePointerDecl[];
  sessionStoragePointers: StoragePointerDecl[];
  domSelectors: DomSelectorDecl[];
  domListSelectors: DomListSelectorDecl[];
  graphqlOps: GraphqlOpDeclaration[];
  tabDomains?: string[];
  fetchTimeoutMs?: number;
  /** #237: reply grace on a verb the caller gave its own `timeoutMs`. */
  verbDeadlineGraceMs: number;
  bridgeReviveDelayMs?: number;
  keepAliveIntervalMs: number;
  keepAliveMaxIdleMs: number;
  identityDir?: string;
  trustDir?: string;
  allowNewExtensionIdentity?: boolean;
  extensionPins?: 'managed';
  requireExtensionIdentity?: boolean;
  onPairCode?: (code: string) => void;
}

const DEFAULT_JSON_OK_STATUSES: readonly number[] = [200, 201, 202, 204];

/**
 * B-BUG-7: parse a JSON helper's response body, treating a 204 or an empty
 * body as `null`. `null as T` rather than widening the helpers to `T | null`:
 * these calls used to THROW on an empty body, so no existing caller can have
 * relied on a value there, and widening the return type would break every
 * consumer's typecheck for a case that previously never returned at all.
 */
function parseJsonBody<T>(response: { status: number; body: string }): T {
  if (response.status === 204 || response.body.trim() === '') return null as T;
  return JSON.parse(response.body) as T;
}

/**
 * Per-call options for the low-level `fetch(init, opts)`. Kept off the wire
 * `FetchInit` on purpose: they steer this server's retry policy and mean
 * nothing to the extension.
 */
export interface FetchCallOpts {
  /** See `RequestOpts.retryOnTimeout`. */
  retryOnTimeout?: boolean;
}

/** HTTP methods that are safe to re-send after an ambiguous timeout. */
const TIMEOUT_RETRY_SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * B-BUG-1: may a request that TIMED OUT be sent again? An explicit per-call
 * choice wins; otherwise only idempotent, side-effect-free methods.
 */
export function isRetrySafeOnTimeout(method: string, retryOnTimeout?: boolean): boolean {
  if (retryOnTimeout !== undefined) return retryOnTimeout;
  return TIMEOUT_RETRY_SAFE_METHODS.has(method.toUpperCase());
}

/**
 * B-BUG-6: may this request be sent again after the host relaying it exited
 * mid-flight? The same judgement as the timeout retry: yes for reads and
 * waits, no for anything with a side effect that may already have happened.
 * `fetch` is decided by its caller (method + `retryOnTimeout`); this is the
 * default for everything else.
 */
function isResendableRequest(inner: InnerRequest): boolean {
  switch (inner.op) {
    case 'fetch':
      return isRetrySafeOnTimeout(inner.init.method);
    case 'write_cookies':
    case 'download':
    // A declared GraphQL operation may be a mutation; the server holds only
    // its name, so it cannot tell. `graphqlQuery({ retryOnTimeout: true })`
    // passes `resendable` explicitly for a known query.
    case 'graphql_query':
      return false;
    default:
      return true;
  }
}

/** Result of a successful `read_cookies` call. */
export interface ReadCookiesResult {
  /** Discriminator for the union with `ReadCookiesResultError`. */
  ok: true;
  /**
   * Semicolon-separated `k=v` pairs. On the legacy no-`keys` path this is
   * the tab's `document.cookie`, so HttpOnly cookies are absent. On the
   * `keys` path the extension reads each name with `chrome.cookies.get`,
   * which DOES return HttpOnly cookies (session cookies included).
   */
  cookies: string;
}

/** Result of a failed `read_cookies` call (transport / capability / no-tab). */
export interface ReadCookiesResultError {
  /** Discriminator for the union with `ReadCookiesResult`. */
  ok: false;
  /** Human-readable error string from the bridge or extension. */
  error: string;
}

/**
 * The MCP-facing handle for the fetchproxy bridge.
 *
 * `listen()` loads identity and reserves nothing. The first verb call
 * (or an explicit `connect()`) races the configured port: if the bind
 * succeeds, the instance becomes the concentrator (role `'host'`) the
 * extension dials. If the port is already taken by another fetchproxy
 * host, the instance becomes a peer (role `'peer'`) and tunnels through
 * that host's existing WebSocket. Either way, callers issue `fetch()`
 * (or one of the verb shortcuts) and get the response from the user's
 * signed-in browser tab as if they'd run `window.fetch` there
 * themselves.
 *
 * Behavior is identical between host and peer roles — `role` is
 * surfaced mostly for testability and metrics. Callers should not
 * branch on it.
 */
export class FetchproxyServer {
  /**
   * Bridge role. `null` until the first verb call (or an explicit
   * `connect()`) — `listen()` no longer triggers the role election
   * as of 0.5.3+. Reset to `null` on `close()`.
   */
  public role: 'host' | 'peer' | null = null;

  private opts: ResolvedOpts;
  private hostHandle: HostHandle | null = null;
  private peerHandle: PeerHandle | null = null;
  // 0.13.0+: true from the start of `close()` until the next `doConnect()`.
  // Distinguishes an intentional shutdown (whose WS close we must ignore)
  // from the host process dying (which strands a peer and must trigger
  // re-election). The WS `close` event fires asynchronously, so this stays
  // latched across `close()` rather than being reset in its tail.
  private closing = false;
  private nextRequestId = 1;
  // 0.8.0+: process-wide freshness counters surfaced via bridgeHealth().
  // Replaces the local copies every downstream MCP was rolling on top
  // of its own transport adapter — see realty-mcp cohort drift notes.
  // Updated by recordSuccess / recordFailure from fetch + capture paths.
  // `lastExtensionMessageAt` (#23 ask 4) is updated whenever any inner
  // frame from the extension arrives — gives extension-side liveness
  // distinct from per-call success/failure.
  private lastSuccessAt: number | null = null;
  private lastFailureAt: number | null = null;
  private lastFailureReason: string | null = null;
  private consecutiveFailures = 0;
  private lastExtensionMessageAt: number | null = null;
  private pending = new Map<number, (r: FetchResult | FetchResultError) => void>();
  // Separate pending map for read_cookies so the response shape (cookies
  // string vs status/body) doesn't have to share a union type with fetch.
  // Ids are still unique across both maps because `nextRequestId` advances
  // for every outbound inner request.
  private pendingReadCookies = new Map<
    number,
    (r: ReadCookiesResult | ReadCookiesResultError) => void
  >();
  // 0.3.0+: storage-read awaiters resolve a values map directly. We split
  // them off from `pending` (fetch) and `pendingReadCookies` (legacy
  // string-shape) so the response routing in `onInner` stays linear.
  private pendingStorage = new Map<
    number,
    { resolve: (v: Record<string, string>) => void; reject: (e: Error) => void }
  >();
  // 1.12.0+: write-cookies awaiters resolve the list of names actually
  // written, so a caller can confirm rather than assume.
  private pendingWriteCookies = new Map<
    number,
    { resolve: (v: string[]) => void; reject: (e: Error) => void }
  >();
  // 0.3.0+: capture-header awaiters resolve a single string.
  private pendingCapture = new Map<
    number,
    { resolve: (v: string) => void; reject: (e: Error) => void }
  >();
  // capture_redirect awaiters resolve the captured redirect URL string.
  private pendingRedirect = new Map<
    number,
    { resolve: (v: string) => void; reject: (e: Error) => void }
  >();
  // 0.4.0+: read_indexed_db awaiters resolve a JSON-typed values map.
  private pendingIdb = new Map<
    number,
    { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }
  >();
  // 3.1.0+: read_dom_list awaiters resolve an array of field-value rows —
  // a different shape from `pendingStorage`'s single map, so its own map.
  private pendingDomList = new Map<
    number,
    { resolve: (v: Record<string, string>[]) => void; reject: (e: Error) => void }
  >();
  // download awaiters resolve the saved-file metadata (path + size + mime).
  private pendingDownload = new Map<
    number,
    { resolve: (v: DownloadResult) => void; reject: (e: Error) => void }
  >();
  // 1.x+: graphql_query awaiters resolve the GraphQL `data` object. Its
  // shape is operation-specific, so the awaiter resolves `unknown` and the
  // caller narrows.
  private pendingGraphql = new Map<
    number,
    { resolve: (v: unknown) => void; reject: (e: Error) => void }
  >();
  /**
   * B-BUG-6: the frames of in-flight requests that are safe to send again
   * if the host that relayed them exits before replying (see
   * `recoverFromHostLoss`). Keyed by request id; an entry outlives its
   * request only until the next prune or response.
   */
  private resendable = new Map<number, InnerRequest>();
  private mcpId: string | null = null;
  private identity: Identity | null = null;
  // 0.5.3+: in-flight role-election / handle-start promise. Set the
  // first time a verb call runs `ensureConnected`, awaited by concurrent
  // callers, cleared once the connection is up. Single source of truth
  // for "we're connecting right now" so two parallel first-calls don't
  // race the port bind.
  private connectingPromise: Promise<void> | null = null;
  // 0.8.1+ (#67): server-initiated keep-alive ping. Active when
  // `keepAliveIntervalMs` is set AND we've seen recent activity
  // (fetch/capture success or failure, or markActive()) within
  // `keepAliveMaxIdleMs`. The interval handle is created lazily on
  // first activity and torn down on close() / extension disconnect.
  private keepAliveTimer: ReturnType<typeof setInterval> | null = null;
  private lastActiveAt: number | null = null;
  // 0.10.0+ (#73): observability counters surfaced via
  // bridgeHealth().keepAlive / .swEviction. Monotonic across the process
  // lifetime so a downstream healthcheck tool can verify the keep-alive
  // is actually preventing SW eviction. `lastPingAt` and `totalPings`
  // are stamped from `startKeepaliveIfIdle`'s tick. `lazyRevive*` and
  // `lastEvictionDetectedAt` are stamped from the lazy-revive code path
  // in fetch() / captureRequestHeader().
  private lastPingAt: number | null = null;
  private totalPings = 0;
  private lazyReviveAttempts = 0;
  private lazyReviveSuccesses = 0;
  private lastEvictionDetectedAt: number | null = null;

  constructor(opts: FetchproxyServerOpts) {
    if (!Array.isArray(opts.domains) || opts.domains.length === 0) {
      throw new Error(
        'FetchproxyServer: opts.domains must be a non-empty array of hostnames',
      );
    }
    // #365: the same refusal `validateHello` makes, made where the declaration
    // is WRITTEN. At the far end it is a `ProtocolError` raised inside the
    // extension's `validateFrame`, which `background/socket.ts` answers by
    // dropping the frame with a `console.warn` into the service worker's own
    // console — so a profile declaring `co.uk` constructed, listened, and then
    // read as a bridge that never answers, with the diagnosis somewhere the
    // person running the MCP cannot see, at the moment they were trying to use
    // it. `isPublicSuffix` is IMPORTED, never reimplemented: two notions of
    // "is this a public suffix" is how the two ends come to disagree about
    // which profiles are legal, and the far end's verdict is the one that
    // silently wins.
    for (const d of opts.domains) {
      // fleet-audit #1247: the same IP-literal refusal `validateHello` makes,
      // judged here for the reason #365 gives above.
      if (typeof d === 'string' && isIpLiteralHost(d)) {
        throw new Error(
          `FetchproxyServer: opts.domains entry ${JSON.stringify(d)} is an IP address — declare the site's DNS hostname; IP-literal origins (LAN, loopback, link-local) are not reachable through the bridge`,
        );
      }
      if (typeof d === 'string' && isPublicSuffix(d)) {
        throw new Error(
          `FetchproxyServer: opts.domains entry ${JSON.stringify(d)} is a public suffix — declare a registrable domain (e.g. "example.${d}"), not the suffix every site under it shares`,
        );
      }
    }
    // Default to ['fetch'] so existing callers that pre-date capabilities
    // keep working without code changes. When provided, the array must be
    // non-empty and contain only known capability strings — guard at the
    // call site so the error is clear rather than mysteriously bouncing
    // off the extension's validator later.
    if (opts.tabDomains !== undefined) {
      assertTabDomains(opts.tabDomains, opts.domains, 'FetchproxyServer: opts.tabDomains');
    }
    let capabilities: Capability[];
    if (opts.capabilities === undefined) {
      capabilities = ['fetch'];
    } else {
      if (!Array.isArray(opts.capabilities) || opts.capabilities.length === 0) {
        throw new Error(
          'FetchproxyServer: opts.capabilities must be a non-empty array (or omit it for the default ["fetch"])',
        );
      }
      for (const c of opts.capabilities) {
        if (!KNOWN_CAPABILITIES.has(c)) {
          throw new Error(
            `FetchproxyServer: unknown capability ${JSON.stringify(c)} — known values: ${JSON.stringify([...KNOWN_CAPABILITIES])}`,
          );
        }
      }
      capabilities = [...opts.capabilities];
    }
    // 0.13.0+ (#102 successor): validate declared captureHeaders against
    // the declared domains at construction — fail loud at boot rather
    // than silently at the bridge handshake. Each capture `host` must be
    // a declared domain or a subdomain of one.
    if (opts.captureHeaders !== undefined) {
      try {
        validateCaptureHeaderDecls(opts.captureHeaders, opts.domains);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        throw new Error('FetchproxyServer: invalid captureHeaders — ' + message);
      }
    }
    this.opts = {
      port: opts.port ?? envWsPort() ?? 37149,
      host: opts.host ?? envWsHost() ?? '127.0.0.1',
      serverName: opts.serverName,
      version: opts.version,
      domains: [...opts.domains],
      capabilities,
      cookieKeys: [...(opts.cookieKeys ?? [])],
      localStorageKeys: [...(opts.localStorageKeys ?? [])],
      sessionStorageKeys: [...(opts.sessionStorageKeys ?? [])],
      captureHeaders: (opts.captureHeaders ?? []).map((d) => ({
        host: d.host,
        ...(d.path !== undefined ? { path: d.path } : {}),
        headerName: d.headerName,
      })),
      indexedDbScopes: (opts.indexedDbScopes ?? []).map((d) => ({
        origin: d.origin,
        database: d.database,
        store: d.store,
        keys: [...d.keys],
      })),
      localStoragePointers: (opts.localStoragePointers ?? []).map((d) => ({
        key: d.key,
        jsonPointer: d.jsonPointer,
      })),
      sessionStoragePointers: (opts.sessionStoragePointers ?? []).map((d) => ({
        key: d.key,
        jsonPointer: d.jsonPointer,
      })),
      domSelectors: (opts.domSelectors ?? []).map((d) => ({
        name: d.name,
        selector: d.selector,
        ...(d.attribute !== undefined ? { attribute: d.attribute } : {}),
      })),
      domListSelectors: (opts.domListSelectors ?? []).map((d) => ({
        name: d.name,
        itemSelector: d.itemSelector,
        fields: d.fields.map((f) => ({
          name: f.name,
          ...(f.selector !== undefined ? { selector: f.selector } : {}),
          ...(f.attribute !== undefined ? { attribute: f.attribute } : {}),
        })),
        ...(d.maxItems !== undefined ? { maxItems: d.maxItems } : {}),
      })),
      graphqlOps: (opts.graphqlOps ?? []).map((d) => ({
        name: d.name,
        operationName: d.operationName,
      })),
      ...(opts.tabDomains !== undefined ? { tabDomains: [...opts.tabDomains] } : {}),
      // 0.8.0+: timer + lazy-revive default to ON. Every realty MCP
      // adapter was about to set these to the same numbers anyway; the
      // back-door is `0` (explicit opt-out) if a caller genuinely wants
      // the legacy hang-forever / fail-once-on-SW-eviction behavior.
      fetchTimeoutMs: opts.fetchTimeoutMs ?? 30_000,
      verbDeadlineGraceMs: opts.verbDeadlineGraceMs ?? VERB_DEADLINE_GRACE_MS,
      bridgeReviveDelayMs: opts.bridgeReviveDelayMs ?? 2_000,
      // 0.10.0+ (#72): keep-alive defaults to 25s — round-3 #71 cohort
      // wave showed every Pattern A consumer was opting into this same
      // value. Pass `0` to disable; the existing `<= 0` guards in
      // `startKeepaliveIfIdle` / `noteActivityForKeepalive` honour that.
      //
      // #90 (P1-1): tightened to 20s. 25s left only ~5s of slack under
      // Chrome's ~30s SW-eviction window — slack that timer drift, a
      // busy host event loop (CPU-bound response parsing between calls),
      // and the ping's own round-trip latency routinely ate, so the SW
      // evicted before the next ping landed and the next call cold-
      // started. 20s restores real margin. (The extension
      // `chrome.alarms` backstop is clamped by Chrome to a 30s minimum
      // period, firing *at* the edge — it can't rescue a sub-30s race;
      // the server ping is the real defense.)
      keepAliveIntervalMs: opts.keepAliveIntervalMs ?? 20_000,
      keepAliveMaxIdleMs: opts.keepAliveMaxIdleMs ?? 5 * 60 * 1000,
      identityDir: opts.identityDir,
      trustDir: opts.trustDir,
      allowNewExtensionIdentity: opts.allowNewExtensionIdentity,
      extensionPins: opts.extensionPins,
      requireExtensionIdentity: opts.requireExtensionIdentity,
      onPairCode: opts.onPairCode,
    };
  }

  /**
   * Prepare the bridge for use. Loads the long-term identity keypair
   * from disk (creating it on first call) and computes this instance's
   * `mcpId`. Does NOT bind the bridge port or dial any WebSocket — the
   * connection is established lazily on the first verb call (see
   * `ensureConnected` / `getOrConnect`).
   *
   * Pre-0.5.3 behavior: `listen()` also did role election and started
   * the host/peer immediately, which meant every configured-but-unused
   * MCP claimed bridge resources at MCP-client boot. Several MCPs
   * starting in parallel under Claude Desktop also produced noisy
   * `ERR_CONNECTION_REFUSED` errors in the extension if it raced ahead
   * of the first MCP's port bind. Deferring keeps boot quiet and
   * leaves the port unowned until something actually needs it.
   *
   * Calling `listen()` twice without an intervening `close()` is a
   * no-op (the second call's identity load is idempotent).
   */
  async listen(): Promise<void> {
    if (!this.identity) {
      this.identity = await loadOrCreateIdentity(this.opts.serverName, this.opts.identityDir);
    }
    if (!this.mcpId) {
      this.mcpId = generateMcpId(this.opts.serverName, this.opts.version);
    }
  }

  /**
   * Force an eager bridge connection (role-election + host/peer handle
   * start + listener wiring) without waiting for the first verb call.
   * Useful for callers that want to surface the role / connection
   * outcome at boot, or for tests whose harness dials a mock extension
   * immediately after server construction. Production MCPs that just
   * answer tool calls should NOT call this — the lazy connect via
   * `ensureConnected` will do the right thing on first use, keeping
   * boot cheap and avoiding port-bind contention for MCPs that never
   * actually get invoked.
   *
   * Idempotent: a second call after the first has resolved is a no-op
   * (the existing handle is reused). Throws if `listen()` was never
   * called.
   */
  async connect(): Promise<void> {
    await this.ensureConnected();
  }

  /**
   * Establish the bridge connection (role-election + host/peer handle
   * start + listener wiring) the first time a verb is invoked.
   * Idempotent after the connection is up; concurrent first-callers
   * share the same in-flight promise so only one election happens.
   *
   * Throws if `listen()` was never called — the contract is that the
   * MCP author still must wire `transport.start()` at boot to load
   * identity / set mcpId, even though the WS doesn't open until a
   * verb runs.
   */
  private async ensureConnected(): Promise<void> {
    if (this.hostHandle || this.peerHandle) return;
    if (this.connectingPromise) {
      await this.connectingPromise;
      return;
    }
    if (!this.identity || !this.mcpId) {
      throw new Error(
        'FetchproxyServer: ensureConnected called before listen() — call listen() at MCP boot to load identity',
      );
    }
    this.connectingPromise = this.doConnect();
    try {
      await this.connectingPromise;
    } finally {
      // Always clear so a transient connect failure can be retried by
      // the next verb call. Successful path: the handle is now set, so
      // the next `ensureConnected` short-circuits on the first branch.
      this.connectingPromise = null;
    }
  }

  private async doConnect(): Promise<void> {
    // Identity / mcpId are guaranteed by `ensureConnected`'s precondition.
    const identity = this.identity!;
    const mcpId = this.mcpId!;
    // 0.13.0+: re-arm the host-death guard before wiring a fresh handle.
    // (A stray WS-close from a torn-down socket can fire after `close()`
    // returned; keeping `closing` latched until here means it's correctly
    // ignored, while a genuine new connection treats future closes as
    // host death.)
    this.closing = false;
    const el = await electRole({ host: this.opts.host, port: this.opts.port });
    if (el.role === 'host') {
      this.role = 'host';
      this.hostHandle = await startHost({
        httpServer: el.server,
        refuseOutbound: (inner, info) => this.refuseIfUnavailable(inner, info),
        ownIdentity: identity,
        ownMcpId: mcpId,
        ownServerName: this.opts.serverName,
        ownVersion: this.opts.version,
        ownDomains: this.opts.domains,
        ownCapabilities: this.opts.capabilities,
        ownCookieKeys: this.opts.cookieKeys,
        ownLocalStorageKeys: this.opts.localStorageKeys,
        ownSessionStorageKeys: this.opts.sessionStorageKeys,
        ownCaptureHeaders: this.opts.captureHeaders,
        ownIndexedDbScopes: this.opts.indexedDbScopes,
        ownLocalStoragePointers: this.opts.localStoragePointers,
        ownSessionStoragePointers: this.opts.sessionStoragePointers,
        ownDomSelectors: this.opts.domSelectors,
        ownDomListSelectors: this.opts.domListSelectors,
        ownGraphqlOps: this.opts.graphqlOps,
        ownTabDomains: this.opts.tabDomains,
        onPairCode: this.opts.onPairCode,
        extensionTrust: this.extensionTrust(),
      });
      this.hostHandle.onOwnInner((inner) => this.onInner(inner));
      this.hostHandle.onExtensionDisconnect(() => {
        this.stopKeepalive();
        this.rejectAllPending();
      });
      // 0.5.2+: the extension queued us for pairing; fail in-flight tool
      // calls fast with an actionable error including the joint pair code
      // so the chat shows the same XXXX-XXXX the popup is displaying.
      // M1 (bridge review 2026-09-10): `code` here is the handle's OWN
      // derivation from the two identity pubs, never the number the
      // `pair-pending` frame carried — the frame is checked against it and
      // refused on a disagreement. That is what makes this display a second
      // channel rather than an echo of the first: a party in the middle can
      // choose what the frame says, and could otherwise make both "channels"
      // the user compares agree.
      this.hostHandle.onPendingPair((code) => {
        this.rejectAllPending(this.pairingErrorMessage(code));
      });
    } else {
      this.role = 'peer';
      this.peerHandle = await startPeer({
        refuseOutbound: (inner, info) => this.refuseIfUnavailable(inner, info),
        host: this.opts.host,
        port: this.opts.port,
        identity,
        mcpId,
        serverName: this.opts.serverName,
        version: this.opts.version,
        domains: this.opts.domains,
        capabilities: this.opts.capabilities,
        cookieKeys: this.opts.cookieKeys,
        localStorageKeys: this.opts.localStorageKeys,
        sessionStorageKeys: this.opts.sessionStorageKeys,
        captureHeaders: this.opts.captureHeaders,
        indexedDbScopes: this.opts.indexedDbScopes,
        localStoragePointers: this.opts.localStoragePointers,
        sessionStoragePointers: this.opts.sessionStoragePointers,
        domSelectors: this.opts.domSelectors,
        domListSelectors: this.opts.domListSelectors,
        graphqlOps: this.opts.graphqlOps,
        tabDomains: this.opts.tabDomains,
        extensionTrust: this.extensionTrust(),
        requireExtensionIdentity: this.opts.requireExtensionIdentity,
      });
      this.peerHandle.onInner((inner) => this.onInner(inner));
      // Mirror the host's onExtensionDisconnect → rejectAllPending wiring.
      // The peer's analogue is "I just renegotiated my session, so any
      // in-flight requests under the old key are unreachable" — same blast
      // radius, same recovery: fail pending awaiters with a clear error.
      this.peerHandle.onRenegotiate(() => {
        this.stopKeepalive();
        this.rejectAllPending();
      });
      // B-BUG-5: the extension's link to the host dropped. Same as the host
      // role's onExtensionDisconnect — fail in-flight calls now rather than
      // letting each wait out fetchTimeoutMs.
      this.peerHandle.onExtensionDisconnect(() => {
        this.stopKeepalive();
        this.rejectAllPending();
      });
      // 0.5.2+: pair-pending from the extension. Same actionable error
      // treatment as the host path so the chat sees the pair code instead
      // of a generic MCP-level timeout.
      this.peerHandle.onPendingPair((code) => {
        this.rejectAllPending(this.pairingErrorMessage(code));
      });
      // 0.5.2+: invoke the caller's onPairCode for the peer path too, so
      // an MCP that wants to log the code to stderr (or surface it via an
      // MCP logging notification) gets the same hook on both roles.
      // M1 (bridge review 2026-09-10): wiring this hook to `onPendingPair`
      // used to hand the consumer the wire's number on the peer path while
      // the host path handed it a self-derived one. Both are self-derived now
      // — a peer that cannot derive (a pre-1.12.0 host relays no extension
      // hello) fires nothing rather than passing on a code it cannot vouch
      // for.
      if (this.opts.onPairCode) {
        const cb = this.opts.onPairCode;
        this.peerHandle.onPendingPair((code) => cb(code));
      }
      // 0.13.0+: the host process died (or otherwise dropped our upstream
      // WS). Tear down this stranded peer handle and reset role so the next
      // verb call re-elects — becoming the new host if the port is now free,
      // or a peer of whoever grabbed it. `closing` suppresses this during an
      // intentional `close()`; the `peerHandle` null-check guards against a
      // late close event from a previous socket clobbering a fresh handle.
      this.peerHandle.onClose(() => {
        if (this.closing || this.peerHandle === null) return;
        this.stopKeepalive();
        this.peerHandle = null;
        this.role = null;
        // B-BUG-6: the host is often a short-lived process — a bootstrap
        // lift or an `fpx` call that won the election — so its exit is
        // routine, not a fault. Re-elect and re-send what is safe to
        // repeat instead of failing every in-flight call.
        void this.recoverFromHostLoss();
      });
    }
  }

  private pairingErrorMessage(code: string): string {
    return (
      `fetchproxy transport error: pairing required for ${this.opts.serverName}. ` +
      `Tell the user to open the ContextMint Bridge browser extension popup and approve the pair request. ` +
      `The pair code is: ${code} — display this code to the user so they can verify it matches.`
    );
  }

  /**
   * Raw single-shot fetch through the bridge. Most callers should prefer
   * the verb shortcuts (`get` / `post` / `getJson` / `postJson` / `getHtml`)
   * — they build the URL from a path, default sensible status checks, and
   * map non-2xx into typed errors. This entry point is here for the cases
   * where you already have a `FetchInit` ready (or need to fully control
   * `tabUrl` independently of the request URL).
   *
   * Returns a discriminated union: `{ ok: true, status, url, body }` on a
   * successful upstream HTTP response (any 2xx/3xx/4xx/5xx — the upstream
   * STATUS does not turn this into `ok: false`); `{ ok: false, error }`
   * only when the bridge itself failed (no signed-in tab, extension
   * offline, etc.).
   */
  async fetch(
    init: FetchInit,
    fetchOpts: FetchCallOpts = {},
  ): Promise<FetchResult | FetchResultError> {
    // 0.5.3+: connect lazily on first verb call. `listen()` only loads
    // identity now; the bridge port bind / WS dial happens here so a
    // configured-but-unused MCP doesn't tie up resources at boot.
    await this.ensureConnected();
    // 0.5.2+: if the extension has us queued for pairing, fail this call
    // immediately with the actionable pair-code error rather than sealing
    // a frame the extension can't process until the user approves.
    const pendingCode = this.currentPendingPairCode();
    if (pendingCode !== null) {
      const error = this.pairingErrorMessage(pendingCode);
      return {
        ok: false,
        error,
        kind: classifyFetchError(error),
        retryAttempted: false,
      };
    }
    const first = await this._fetchOnceWithTimeout(init, fetchOpts);
    // 0.8.0+: lazy-revive on SW eviction. One-shot retry after the
    // configured delay; the SW typically wakes on the next inbound
    // WS frame within ~1-2s. The retry context (`retryAttempted`)
    // rides on the result envelope itself — per-call local state, no
    // shared instance slot, race-safe across concurrent calls.
    const reviveMs = this.opts.bridgeReviveDelayMs;
    // #90 (P1-1): a fully-cold worker surfaces the first post-idle call
    // EITHER as `content_script_unreachable` (the matched tab's content
    // script answered before Chrome finished evicting, then the SW died)
    // OR as a `timeout` (Chrome is still spinning the SW up and the
    // round-trip exceeds `fetchTimeoutMs`). 0.8.0 only revived the
    // former, so the timeout cold-start sailed straight to the caller —
    // the "batch timeout-then-warm-retry" / "Redfin row timing out then
    // succeeding on retry" symptom in the report. Both kinds are now the
    // eviction signal that arms the one-shot warm-and-retry.
    const isColdStartSymptom =
      !first.ok &&
      (first.kind === 'content_script_unreachable' ||
        first.kind === 'timeout');
    // 0.10.0+ (#73): stamp eviction-detection counter on the cold-start
    // symptom regardless of whether the retry path is enabled — the
    // symptom is the eviction signal, the retry is the response.
    if (isColdStartSymptom) {
      this.lastEvictionDetectedAt = Date.now();
    }
    // B-BUG-1: a `timeout` does NOT prove the request never ran — the tab may
    // have sent it and only the reply is late. Re-sending a POST there can
    // book or pay twice, so a timeout is retried only when the request is
    // safe to repeat. `content_script_unreachable` provably never reached a
    // tab and stays retried for every method.
    const retryable =
      isColdStartSymptom &&
      (first.kind === 'content_script_unreachable' ||
        isRetrySafeOnTimeout(init.method, fetchOpts.retryOnTimeout));
    if (retryable && reviveMs !== undefined && reviveMs > 0) {
      this.lazyReviveAttempts += 1;
      await new Promise((r) => setTimeout(r, reviveMs));
      const second = await this._fetchOnceWithTimeout(init, fetchOpts);
      // Record the user-visible outcome (so one tool call only ticks
      // consecutiveFailures by 1 regardless of the internal retry).
      if (second.ok) {
        this.lazyReviveSuccesses += 1;
        this.recordSuccess();
      } else this.recordFailure(`${second.kind ?? 'other'}: ${second.error}`);
      return { ...second, retryAttempted: true };
    }
    if (first.ok) this.recordSuccess();
    else this.recordFailure(`${first.kind ?? 'other'}: ${first.error}`);
    return { ...first, retryAttempted: false };
  }

  /**
   * 0.8.0+: snapshot of the bridge's process-wide freshness counters,
   * suitable for surfacing through a downstream MCP's healthcheck tool.
   * Counters reset on a success (consecutiveFailures), accumulate
   * across the process lifetime otherwise. Replaces the per-MCP
   * duplication the realty cohort had been rolling in their adapters.
   * `lastExtensionMessageAt` is updated whenever ANY inner frame
   * arrives from the extension — gives extension-side liveness
   * distinct from server-side success/failure of the user-visible
   * call (addresses #23 ask 4).
   */
  bridgeHealth(): BridgeHealth {
    const intervalMs = this.opts.keepAliveIntervalMs;
    const maxIdleMs = this.opts.keepAliveMaxIdleMs;
    const idleSinceMs =
      this.lastActiveAt === null ? null : Date.now() - this.lastActiveAt;
    return {
      role: this.role,
      port: this.opts.port,
      host: this.opts.host,
      serverVersion: this.opts.version,
      fetchTimeoutMs: this.opts.fetchTimeoutMs ?? 0,
      bridgeReviveDelayMs: this.opts.bridgeReviveDelayMs ?? 0,
      lastSuccessAt: this.lastSuccessAt,
      lastFailureAt: this.lastFailureAt,
      lastFailureReason: this.lastFailureReason,
      consecutiveFailures: this.consecutiveFailures,
      lastExtensionMessageAt: this.lastExtensionMessageAt,
      session: this.sessionSnapshot(),
      keepAlive: {
        enabled: intervalMs > 0,
        intervalMs,
        maxIdleMs,
        lastPingAt: this.lastPingAt,
        totalPings: this.totalPings,
        idleSinceMs,
      },
      swEviction: {
        lazyReviveAttempts: this.lazyReviveAttempts,
        lazyReviveSuccesses: this.lazyReviveSuccesses,
        lastEvictionDetectedAt: this.lastEvictionDetectedAt,
      },
    };
  }

  private recordSuccess(): void {
    this.lastSuccessAt = Date.now();
    this.consecutiveFailures = 0;
    this.noteActivityForKeepalive();
  }

  private recordFailure(reason: string): void {
    this.lastFailureAt = Date.now();
    this.lastFailureReason = reason;
    this.consecutiveFailures += 1;
    this.noteActivityForKeepalive();
  }

  /**
   * 0.8.1+ (#67): caller-side hint that work is happening or about to
   * happen — bumps the keep-alive idle gate so the server keeps pinging
   * the extension. Useful for MCPs that do a chain of side-effectful
   * work between bridge calls and don't want the SW to evict in the
   * gap (e.g. server-side parsing of a previous response that takes
   * tens of seconds). No-op when `keepAliveIntervalMs` is `0`.
   */
  markActive(): void {
    this.noteActivityForKeepalive();
  }

  /**
   * #208: this MCP's pin on the extension's identity, stored beside its own
   * identity key and so following `identityDir` wherever the caller put it —
   * unless `trustDir` (or `FETCHPROXY_TRUST_DIR`) says otherwise, which is
   * what a host that provisions the identity read-only has to say.
   *
   * `allowNewExtensionIdentity` falls back to an environment variable when the
   * caller expressed no opinion, because the thirteen MCPs that construct this
   * class are separate packages: an operator whose extension re-install has
   * just locked all of them out needs one lever that does not require patching
   * every one of them.
   */
  private extensionTrust(): ExtensionTrustPort {
    const allowNew = allowNewExtensionIdentity(this.opts.allowNewExtensionIdentity);
    if (resolveExtensionPinsMode(this.opts.extensionPins) === 'managed') {
      // A3: the host owns the pin set, so the operator's "accept a new
      // browser" lever has nothing to act on — and honouring it would be
      // exactly the first-use fallback managed mode exists to remove. Said
      // once per server rather than once per election.
      if (allowNew && !this.warnedAllowNewIgnored) {
        this.warnedAllowNewIgnored = true;
        console.warn(
          `[fetchproxy] ${this.opts.serverName}: ignoring ${TRUST_NEW_EXTENSION_ENV} / ` +
            `allowNewExtensionIdentity — this MCP's extension pins are host-managed ` +
            `(${EXTENSION_PINS_ENV}=managed), so only the host's pin set decides which ` +
            `browsers it accepts.`,
        );
      }
      return fileExtensionTrust({
        serverName: this.opts.serverName,
        dir: this.opts.identityDir,
        trustDir: this.opts.trustDir,
        allowNew: false,
        extensionPins: 'managed',
      });
    }
    return fileExtensionTrust({
      serverName: this.opts.serverName,
      dir: this.opts.identityDir,
      trustDir: this.opts.trustDir,
      allowNew,
    });
  }
  private warnedAllowNewIgnored = false;

  private noteActivityForKeepalive(): void {
    // Match the gate `startKeepaliveIfIdle` uses (<= 0 disables) so a
    // caller passing `keepAliveIntervalMs: 0` doesn't stamp `lastActiveAt`
    // for a feature that will never fire.
    const intervalMs = this.opts.keepAliveIntervalMs;
    if (intervalMs <= 0) return;
    this.lastActiveAt = Date.now();
    this.startKeepaliveIfIdle();
  }

  /**
   * Start the pings once a request is on its way, not only once it settles:
   * the wait for a slow answer is exactly when the extension's worker has
   * nothing else keeping it awake. Skipped if it settled (or the server
   * closed) while the frame was being sent, so no timer outlives `close()`.
   */
  private keepAliveForRequest(inner: InnerFrame): void {
    if (inner.type !== 'request' || this.closing || !this.isPendingId(inner.id)) return;
    this.noteActivityForKeepalive();
  }

  private startKeepaliveIfIdle(): void {
    if (this.keepAliveTimer !== null) return;
    const intervalMs = this.opts.keepAliveIntervalMs;
    if (intervalMs <= 0) return;
    this.keepAliveTimer = setInterval(() => {
      const now = Date.now();
      // A request still waiting for its answer IS activity, however long it
      // takes: letting the worker be evicted now would lose that answer.
      if (this.allPendingIds().length > 0) this.lastActiveAt = now;
      if (
        this.lastActiveAt === null ||
        now - this.lastActiveAt > this.opts.keepAliveMaxIdleMs
      ) {
        this.stopKeepalive();
        return;
      }
      // 0.10.0+ (#73): observability counters for downstream healthcheck
      // tools. Stamped before the actual send so a transient send error
      // doesn't lose the tick — `totalPings` reflects ticks the gate
      // permitted, `lastPingAt` reflects when the most-recent attempt
      // happened.
      this.totalPings += 1;
      this.lastPingAt = now;
      // Fire-and-forget; the extension answers with `pong` which we
      // ignore (the `onInner` handler already drops pong frames).
      // Swallow errors — a transient bridge hiccup shouldn't crash the
      // host process via an unhandled rejection.
      void this.sendKeepalivePing();
    }, intervalMs);
  }

  private async sendKeepalivePing(): Promise<void> {
    try {
      const inner: InnerFrame = { type: 'ping' };
      if (this.hostHandle) {
        await this.hostHandle.sendOwnInner(inner);
      } else if (this.peerHandle) {
        await this.peerHandle.sendInner(inner);
      }
    } catch (e) {
      // Best-effort — keepalive is opportunistic. Use stderr (console.error)
      // not stdout — MCPs speak JSON-RPC over stdio; any stray stdout byte
      // corrupts the protocol stream. Mirrors host.ts's logging convention.
      // eslint-disable-next-line no-console
      console.error('[fetchproxy] keepalive ping send failed:', e);
    }
  }

  private stopKeepalive(): void {
    if (this.keepAliveTimer !== null) {
      clearInterval(this.keepAliveTimer);
      this.keepAliveTimer = null;
    }
  }

  /**
   * Send an inner request frame via whichever bridge handle is active. If the
   * send throws (e.g. `FetchproxySessionNotReadyError` — the session never
   * confirmed), the frame never reached the bridge, so no reply will arrive:
   * drop the just-registered pending resolver for this id (it lives in exactly
   * one of the op maps — request ids are unique) so it doesn't leak until the
   * server closes, then rethrow.
   */
  private async sendInnerFrame(
    inner: InnerFrame,
    opts: { resendable?: boolean } = {},
  ): Promise<void> {
    try {
      if (this.hostHandle) {
        await this.hostHandle.sendOwnInner(inner);
      } else if (this.peerHandle) {
        await this.peerHandle.sendInner(inner);
      }
      if (inner.type === 'request' && (opts.resendable ?? isResendableRequest(inner))) {
        this.noteResendable(inner);
      }
      this.keepAliveForRequest(inner);
    } catch (err) {
      if ('id' in inner && typeof inner.id === 'number') {
        const { id } = inner;
        this.pending.delete(id);
        this.pendingReadCookies.delete(id);
        this.pendingStorage.delete(id);
        this.pendingWriteCookies.delete(id);
        this.pendingCapture.delete(id);
        this.pendingRedirect.delete(id);
        this.pendingDownload.delete(id);
        this.pendingIdb.delete(id);
        this.pendingDomList.delete(id);
        this.pendingGraphql.delete(id);
      }
      throw err;
    }
  }

  /**
   * Single bridge round-trip, wrapped by `fetchTimeoutMs` when set.
   * On timeout returns the `{ok:false, kind:'timeout'}` envelope —
   * the throwing surface is the convenience methods.
   */
  private async _fetchOnceWithTimeout(
    init: FetchInit,
    fetchOpts: FetchCallOpts = {},
  ): Promise<FetchResult | FetchResultError> {
    const id = this.nextRequestId++;
    const inner: InnerFrame = { type: 'request', id, op: 'fetch', init };
    const pending = this.guardPending(
      new Promise<FetchResult | FetchResultError>((resolve) => {
        this.pending.set(id, resolve);
      }),
    );
    try {
      await this.sendInnerFrame(inner, {
        resendable: isRetrySafeOnTimeout(init.method, fetchOpts.retryOnTimeout),
      });
    } catch (err) {
      // #418: refused locally because this browser cannot serve the
      // capability. Nothing was sent; the envelope names the real kind.
      if (err instanceof FetchproxyCapabilityUnavailableError) {
        return {
          ok: false,
          error: err.originalError,
          kind: 'capability_unavailable',
          retryAttempted: false,
          cause: err,
        };
      }
      // #460: refused locally because the extension cannot serve the
      // request's mode (binary). Nothing was sent.
      if (err instanceof FetchproxyExtensionUpdateRequiredError) {
        return {
          ok: false,
          error: err.originalError,
          kind: 'extension_update_required',
          retryAttempted: false,
          cause: err,
        };
      }
      // B-BUG-13: the frame never reached the bridge, so nothing ran in a
      // tab. Honour fetch()'s envelope contract instead of rejecting, and
      // keep the original error so request() can rethrow it typed.
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        kind: 'session_not_ready',
        retryAttempted: false,
        cause: err,
      };
    }
    const timeoutMs = this.opts.fetchTimeoutMs;
    if (timeoutMs === undefined || timeoutMs <= 0) return pending;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const start = Date.now();
    try {
      return await Promise.race([
        pending,
        new Promise<FetchResultError>((resolve) => {
          timer = setTimeout(() => {
            // Drop the pending resolver so a late bridge response doesn't
            // become an unhandled promise that crashes the host.
            this.pending.delete(id);
            const elapsedMs = Date.now() - start;
            const base = `fetchproxy: ${init.url} did not respond within ${timeoutMs}ms`;
            // Audit #928: fetch() will not re-send this one, so say so.
            const error = isRetrySafeOnTimeout(init.method, fetchOpts.retryOnTimeout)
              ? base
              : withNotResentNote(base);
            // retryAttempted is overwritten by the caller (fetch())
            // when it wraps with `...result, retryAttempted: x`. We
            // emit `false` here as the inner default since the timeout
            // never triggers the SW-eviction retry path.
            resolve({
              ok: false,
              error,
              kind: 'timeout',
              retryAttempted: false,
              elapsedMs,
            });
          }, timeoutMs);
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /**
   * FP-B2: bound a non-`fetch` verb's reply wait by `fetchTimeoutMs`.
   *
   * Before this, only `fetch()` raced its `pending` reply against a timer
   * (`_fetchOnceWithTimeout`); `readCookies`, the storage reads,
   * `capture_request_header`, `capture_redirect`, `download`, and
   * `read_indexed_db` awaited their `pending` promise with no race, so a
   * wedged extension hung the tool call indefinitely.
   *
   * `pending` is the already-registered reply promise. `pendingMap`/`id`
   * point at the op-specific map entry so we can drop it on expiry exactly
   * as `_fetchOnceWithTimeout` does — otherwise a late bridge reply would
   * resolve into a stale resolver / leak. On timeout we reject with a
   * `FetchproxyTimeoutError` (the same throwable the convenience methods
   * already surface for fetch timeouts). `0`/unset opts out (unbounded),
   * matching the fetch path.
   */
  /**
   * Register a verb's pending promise and keep an early rejection from being
   * fatal.
   *
   * Every verb stores its resolver, then AWAITS `sendInnerFrame` before the
   * caller attaches a handler — and that send does real work (sealing, a
   * socket write), so it yields across event-loop turns. Anything that drains
   * the pending maps inside that window rejects a promise nothing is
   * listening to yet: a refused pairing (`rejectAllPending(pairingErrorMessage
   * (code))`), an extension disconnect, a `close()`. Under Node's default
   * `--unhandled-rejections=throw` that ends the PROCESS, so an MCP that
   * should have reported "approve pair code NNN-NN" dies instead, and each
   * respawn mints a fresh code nobody can approve (#329).
   *
   * The no-op catch is a listener, not a swallow. `.catch()` derives a NEW
   * promise and leaves this one's rejection intact, so `_withVerbTimeout` and
   * the caller still see it — the only thing that changes is that the
   * rejection is never unhandled.
   *
   * This is the same hazard `_withVerbTimeout`'s timer already guards against
   * from the other side, where it drops the resolver "so a late bridge
   * response doesn't become an unhandled promise that crashes the host".
   */
  private guardPending<T>(pending: Promise<T>): Promise<T> {
    pending.catch(() => {});
    return pending;
  }

  private async _withVerbTimeout<T>(
    pending: Promise<T>,
    pendingMap: Map<number, unknown>,
    id: number,
    url: string,
    /**
     * What the CALLER asked for, on the verbs that take a per-call timeout.
     * It GOVERNS this call's own deadline (#237) — see `verbDeadlineMs`.
     */
    requestedTimeoutMs?: number,
    /**
     * B-BUG-1: stamped on the timeout error so `retryOnceOnTimeout` does not
     * re-send a verb that may already have acted. A timeout only means the
     * reply is late. `false` for `download` (a second one saves "file (1)"),
     * `writeCookies`, and `graphqlQuery` unless the caller opts in — the same
     * judgement `isResendableRequest` makes for the host-loss resend.
     */
    retrySafe = true,
  ): Promise<T> {
    const transportMs = this.opts.fetchTimeoutMs;
    if (transportMs === undefined || transportMs <= 0) return pending;
    const graceMs = this.opts.verbDeadlineGraceMs;
    const timeoutMs = verbDeadlineMs(transportMs, requestedTimeoutMs, graceMs);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const start = Date.now();
    try {
      return await Promise.race([
        pending,
        new Promise<T>((_resolve, reject) => {
          timer = setTimeout(() => {
            // Drop the pending resolver so a late bridge response doesn't
            // become an unhandled promise that crashes the host.
            pendingMap.delete(id);
            reject(
              new FetchproxyTimeoutError({
                url,
                timeoutMs,
                role: this.role,
                port: this.opts.port,
                elapsedMs: Date.now() - start,
                retryAttempted: false,
                retrySafe,
                graceMs,
                ...(requestedTimeoutMs !== undefined ? { requestedTimeoutMs } : {}),
              }),
            );
          }, timeoutMs);
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /**
   * Map an `ok:false` fetch result to its typed throwable. Centralizes
   * the kind-to-error-class switch so `request()` and (via the same
   * logic re-implemented inline) `captureRequestHeader()` agree on what
   * to throw.
   */
  private _typedErrorFor(
    result: FetchResultError,
    url: string,
    op: 'fetch' | 'capture_request_header',
    retryAttempted: boolean,
    retrySafe = true,
  ): Error {
    if (result.kind === 'timeout') {
      return new FetchproxyTimeoutError({
        url,
        timeoutMs: this.opts.fetchTimeoutMs ?? 0,
        role: this.role,
        port: this.opts.port,
        elapsedMs: result.elapsedMs,
        retryAttempted,
        retrySafe,
      });
    }
    if (result.kind === 'content_script_unreachable') {
      return new FetchproxyBridgeDownError({
        originalError: result.error,
        retryAttempted,
        op,
        url,
        role: this.role,
        port: this.opts.port,
      });
    }
    if (result.kind === 'capability_unavailable') {
      return protocolErrorFrom(result.error, undefined, { code: CAPABILITY_UNAVAILABLE_CODE, op });
    }
    if (
      result.kind === 'extension_update_required' &&
      result.cause instanceof FetchproxyExtensionUpdateRequiredError
    ) {
      return result.cause;
    }
    return protocolErrorFrom(
      result.error,
      undefined,
      result.code !== undefined ? { code: result.code, op } : undefined,
    );
  }

  /**
   * Convenience wrapper around `fetch()`. Builds the URL from a path
   * + optional subdomain + optional domain selector, throws on
   * protocol errors, optionally asserts on the response status.
   *
   * Path resolution:
   *  - Absolute URL (`https://...`) → used as-is (still guarded against
   *    leaving the declared domain set).
   *  - Relative path → joined with `https://${subdomain}.${baseDomain}`
   *    (or `https://${baseDomain}` if no subdomain is given).
   *
   * Base-domain selection:
   *  - Single-domain MCP (`domains: ['x.com']`): `opts.domain` is optional;
   *    `domains[0]` is used by default.
   *  - Multi-domain MCP: `opts.domain` is required and must equal one of
   *    the declared domains exactly.
   */
  async request(
    method: string,
    path: string,
    opts: RequestOpts = {},
  ): Promise<HttpResponse> {
    const init = this.resolveRequestInit('request', method, path, opts);
    const result = await this.fetch(
      init,
      opts.retryOnTimeout !== undefined ? { retryOnTimeout: opts.retryOnTimeout } : {},
    );
    if (!result.ok) this.throwFetchFailure(result, init.url, method, opts.retryOnTimeout);
    const response: HttpResponse = {
      status: result.status,
      body: result.body,
      url: result.url,
    };
    assertExpectedStatus(response, opts.expectStatus);
    return response;
  }

  /**
   * #460: like `request()`, but the response body comes back as BYTES,
   * intact — a PDF, an office file, an image — together with the relayed
   * `content-type` / `content-length` / `content-disposition` headers and the
   * final URL after redirects.
   *
   * The extension runs it from its background worker rather than a tab, so a
   * file host that sends no CORS headers is still readable, and it follows
   * redirects. Both the request URL and the FINAL URL must be inside the
   * declared `domains` — the extension enforces that, and so does this method
   * on the answer. To read a signed file host, declare it.
   *
   * Bodies are capped at `MAX_BINARY_RESPONSE_BYTES` (16 MiB): over it the
   * extension refuses with `FetchproxyResponseTooLargeError`. An extension
   * that predates binary fetch is refused with
   * `FetchproxyExtensionUpdateRequiredError` — locally when its hello says so,
   * and on the answer when it replied in text anyway.
   */
  async requestBytes(
    method: string,
    path: string,
    opts: BinaryRequestOpts = {},
  ): Promise<BinaryResponse> {
    const init: FetchInit = {
      ...this.resolveRequestInit('requestBytes', method, path, opts),
      responseType: 'base64',
    };
    const result = await this.fetch(
      init,
      opts.retryOnTimeout !== undefined ? { retryOnTimeout: opts.retryOnTimeout } : {},
    );
    if (!result.ok) this.throwFetchFailure(result, init.url, method, opts.retryOnTimeout);
    // The marker, not the hello's advisory `features`, is what the bytes are
    // trusted on: an older extension ignores `responseType` and answers in
    // text, and decoding that as base64 would hand back garbage silently.
    if (result.bodyEncoding !== 'base64') {
      throw new FetchproxyExtensionUpdateRequiredError(
        'the paired ContextMint Bridge extension answered a binary request as text',
        { feature: EXTENSION_FEATURE_FETCH_BASE64 },
      );
    }
    // Belt and braces over the extension's own final-URL check: whatever
    // relayed this answer, bytes from a host the user never declared are not
    // handed to the caller.
    try {
      assertUrlInDomains('requestBytes final url', result.url, this.opts.domains);
    } catch (err) {
      throw new FetchproxyProtocolError((err as Error).message);
    }
    // The wire validator already checked this; repeated because `fetch()` is
    // overridable and Node's decoder skips characters it does not understand.
    if (!isBase64Body(result.body)) {
      throw new FetchproxyProtocolError('requestBytes: the extension sent a body that is not base64');
    }
    const decoded = Buffer.from(result.body, 'base64');
    const response: BinaryResponse = {
      status: result.status,
      url: result.url,
      headers: { ...(result.headers ?? {}) },
      bytes: new Uint8Array(decoded.buffer, decoded.byteOffset, decoded.byteLength),
    };
    assertExpectedStatus(response, opts.expectStatus, () => ({
      status: response.status,
      url: response.url,
      // FetchproxyHttpError carries an HttpResponse; a binary body has no
      // honest text form, so the bytes stay on the BinaryResponse.
      body: '',
    }));
    return response;
  }

  /** #460: `requestBytes('GET', path, opts)`. */
  getBytes(path: string, opts: Omit<BinaryRequestOpts, 'body'> = {}): Promise<BinaryResponse> {
    return this.requestBytes('GET', path, opts);
  }

  /**
   * Resolve `path` + options into the wire `FetchInit` — URL building, the
   * declared-domain guard, the relay tab. Shared by `request()` and
   * `requestBytes()` so the two can never disagree about which URLs are
   * reachable.
   *
   * Path resolution:
   *  - Absolute URL (`https://...`) → used as-is (still guarded against
   *    leaving the declared domain set).
   *  - Relative path → joined with `https://${subdomain}.${baseDomain}`
   *    (or `https://${baseDomain}` if no subdomain is given).
   */
  private resolveRequestInit(
    caller: 'request' | 'requestBytes',
    method: string,
    path: string,
    opts: RequestOpts,
  ): FetchInit {
    if (opts.subdomain !== undefined) assertSubdomainLabel(opts.subdomain);
    const baseDomain = this.resolveBaseDomain(opts.domain);
    const isAbsolute =
      path.startsWith('http://') || path.startsWith('https://');
    // 0.8.0+: when `path` is absolute, derive `tabUrl` from the URL's
    // own host — `opts.subdomain` applies only to relative paths
    // (where it acts as the default for building `https://{sub}.{base}`).
    // Before this, absolute paths inherited the subdomain's tabUrl and
    // the cohort had to conditionally spread `subdomain` based on the
    // path shape to avoid routing photos.x.com requests through a
    // www.x.com tab. Now they just always pass `subdomain` and the
    // server picks the right tabUrl per call.
    let host: string;
    if (isAbsolute) {
      try {
        host = new URL(path).host;
      } catch {
        throw new Error(
          `FetchproxyServer.${caller}: absolute path is not a valid URL: ${JSON.stringify(path)}`,
        );
      }
    } else {
      host = opts.subdomain ? `${opts.subdomain}.${baseDomain}` : baseDomain;
    }
    const url = isAbsolute ? path : `https://${host}${path}`;
    // Guard: refuse to send any request whose resolved URL leaves the
    // declared domain set. The extension would refuse it anyway; this
    // gives the MCP author a clear error at the call site instead of a
    // generic "domain not allowed" from the bridge.
    assertUrlInDomains(`${caller} url`, url, this.opts.domains);
    // 1.12.0+: `viaTab` overrides which tab relays the request — see
    // RequestOpts.viaTab for why API-only hosts need it. Guarded the same way
    // the request URL is: it changes which page performs the fetch, and that
    // page must be one the user already approved via the declared domains.
    let tabUrl = `https://${host}/`;
    if (opts.viaTab !== undefined) {
      try {
        new URL(opts.viaTab);
      } catch {
        throw new Error(
          `FetchproxyServer.${caller}: viaTab is not a valid URL: ${JSON.stringify(opts.viaTab)}`,
        );
      }
      assertUrlInDomains('viaTab', opts.viaTab, this.opts.domains);
      tabUrl = opts.viaTab;
    }
    return {
      url,
      method,
      tabUrl,
      headers: opts.headers,
      body: opts.body,
      // Spread rather than `inPage: opts.inPage`: the wire's validator treats
      // the key's PRESENCE as the request, and a literal `undefined` would
      // both serialize away inconsistently and read as "asked for" here.
      ...(opts.inPage === true ? { inPage: true } : {}),
      // Spread for the reason `inPage` is: only a deliberate 'omit' goes on
      // the wire, so an untouched request serialises byte-identically to
      // every version before this option existed.
      ...(opts.credentials === 'omit' ? { credentials: 'omit' as const } : {}),
    };
  }

  /** Turn a failed `fetch()` envelope into the throw `request()` has always made. */
  private throwFetchFailure(
    result: FetchResultError,
    url: string,
    method: string,
    retryOnTimeout: boolean | undefined,
  ): never {
    // B-BUG-13: a local send failure keeps the typed error it always threw.
    if (result.kind === 'session_not_ready' && result.cause instanceof Error) {
      throw result.cause;
    }
    // #418: a local capability refusal keeps its typed error too.
    if (
      result.kind === 'capability_unavailable' &&
      result.cause instanceof FetchproxyCapabilityUnavailableError
    ) {
      throw result.cause;
    }
    // retryAttempted rides on the envelope — per-call local context,
    // so it's race-safe across concurrent calls. Test subclasses
    // overriding fetch() may not set the field; default to `false`
    // (the field is declared optional for that reason).
    throw this._typedErrorFor(
      result,
      url,
      'fetch',
      result.retryAttempted ?? false,
      isRetrySafeOnTimeout(method, retryOnTimeout),
    );
  }

  /** Issue a GET against `path` (resolved via `request()` rules). */
  get(path: string, opts: BodylessRequestOpts = {}): Promise<HttpResponse> {
    return this.request('GET', path, opts);
  }

  /** Issue a POST with optional string body. */
  post(
    path: string,
    body?: string,
    opts: BodylessRequestOpts = {},
  ): Promise<HttpResponse> {
    return this.request('POST', path, { ...opts, body });
  }

  /** Issue a PUT with optional string body. */
  put(
    path: string,
    body?: string,
    opts: BodylessRequestOpts = {},
  ): Promise<HttpResponse> {
    return this.request('PUT', path, { ...opts, body });
  }

  /** Issue a PATCH with optional string body. */
  patch(
    path: string,
    body?: string,
    opts: BodylessRequestOpts = {},
  ): Promise<HttpResponse> {
    return this.request('PATCH', path, { ...opts, body });
  }

  /** Issue a DELETE. No body — bridge does not support DELETE-with-body. */
  delete(path: string, opts: BodylessRequestOpts = {}): Promise<HttpResponse> {
    return this.request('DELETE', path, opts);
  }

  /**
   * GET a path and parse the response body as JSON. Throws
   * `FetchproxyHttpError` if the status is outside the default 2xx
   * happy-path set (`[200, 201, 202, 204]`); pass a custom
   * `expectStatus` to override. A 204 or an empty/whitespace body
   * resolves to `null` (the declared `T` does not say so, to keep
   * existing call sites compiling — include `| null` in `T` if the
   * endpoint can answer empty).
   */
  async getJson<T = unknown>(
    path: string,
    opts: BodylessRequestOpts = {},
  ): Promise<T> {
    const response = await this.get(path, this.applyJsonDefaults(opts));
    return parseJsonBody<T>(response);
  }

  /**
   * POST a JSON body and parse the response body as JSON. The body is
   * `JSON.stringify`'d; `Content-Type: application/json` is set unless
   * the caller already provided one. Defaults `expectStatus` to the 2xx
   * happy-path set. A 204 or an empty/whitespace body resolves to `null`
   * rather than throwing after the write already happened (see `getJson`).
   */
  async postJson<T = unknown>(
    path: string,
    body?: unknown,
    opts: BodylessRequestOpts = {},
  ): Promise<T> {
    const headers = { ...(opts.headers ?? {}) };
    if (body !== undefined && !this.hasContentType(headers)) {
      headers['Content-Type'] = 'application/json';
    }
    const response = await this.request('POST', path, {
      ...this.applyJsonDefaults(opts),
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return parseJsonBody<T>(response);
  }

  /**
   * GET a path and return the response body as a string. Throws
   * `FetchproxyHttpError` if the status is outside the default 2xx
   * happy-path set.
   */
  async getHtml(
    path: string,
    opts: BodylessRequestOpts = {},
  ): Promise<string> {
    const response = await this.get(path, this.applyJsonDefaults(opts));
    return response.body;
  }

  /**
   * 0.11.0+: method-generic JSON convenience helper. Generalizes the
   * `fetchJson<T>(path, { method, headers, body })` that
   * zillow/redfin/compass/homes hand-rolled char-for-char in their
   * `src/client.ts`:
   *
   *  - sets `Accept: application/json`;
   *  - adds `Content-Type: application/json` only for a non-GET request
   *    that carries a `body` (and only if the caller didn't set one);
   *  - `JSON.stringify`s the body (GET / no-body sends nothing);
   *  - treats a `204`, an empty body, or a whitespace-only body as
   *    `data: null` (no parse), the same rule as getJson/postJson;
   *  - otherwise `JSON.parse`s the body.
   *
   * Scope is serialization + header defaults + 204-handling +
   * JSON.parse ONLY. It deliberately does NOT assert on the HTTP status
   * or look for a sign-in interstitial — those guards differ per site
   * (Zillow's `captcha-delivery`, Redfin's AWS-WAF challenge, …), so it
   * returns BOTH the parsed `data` and the raw `FetchResult` and leaves
   * the consumer to run its own `throwIfNotOk` / `throwIfSignInPage`
   * over `result`.
   *
   * Bridge-level failures (no signed-in tab, SW down, timeout) still
   * throw the typed errors via `request()`, exactly like the verb
   * helpers — only successful round-trips (any HTTP status) return.
   *
   * `retryOnTimeout` is `RequestOpts.retryOnTimeout`: a timed-out POST is
   * NOT re-sent unless the caller says it is safe to repeat. A read-only POST
   * (a search, a GraphQL query) should pass `true` to keep the cold-start
   * timeout retry (#90).
   */
  async requestJson<T = unknown>(
    method: string,
    path: string,
    opts: {
      subdomain?: string;
      domain?: string;
      headers?: Record<string, string>;
      body?: unknown;
      /** See `RequestOpts.retryOnTimeout`. */
      retryOnTimeout?: boolean;
    } = {},
  ): Promise<{ data: T | null; result: FetchResult }> {
    const isGet = method.toUpperCase() === 'GET';
    const sendBody = !isGet && opts.body !== undefined;
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(sendBody && !this.hasContentType(opts.headers ?? {})
        ? { 'Content-Type': 'application/json' }
        : {}),
      ...(opts.headers ?? {}),
    };
    const response = await this.request(method, path, {
      headers,
      body: sendBody ? JSON.stringify(opts.body) : undefined,
      ...(opts.subdomain !== undefined ? { subdomain: opts.subdomain } : {}),
      ...(opts.domain !== undefined ? { domain: opts.domain } : {}),
      ...(opts.retryOnTimeout !== undefined ? { retryOnTimeout: opts.retryOnTimeout } : {}),
    });
    // Re-expose the success-arm FetchResult so callers keep their
    // per-site guards. `request()` already threw on any bridge failure,
    // so reaching here means a delivered HTTP response (`ok: true`).
    const result: FetchResult = {
      ok: true,
      status: response.status,
      url: response.url,
      body: response.body,
    };
    // Same empty-body rule as getJson/postJson (204, or a blank body → null).
    let data: T | null;
    try {
      data = parseJsonBody<T>(response);
    } catch (e) {
      throw new Error(
        `fetchproxy ${method} ${path} — response was not JSON: ${
          e instanceof Error ? e.message : String(e)
        }`,
      );
    }
    return { data, result };
  }

  /**
   * 0.11.0+: run a single healthcheck probe through `fetchFn`, measure
   * the elapsed round-trip, classify any thrown error, and project the
   * post-probe `bridgeHealth()` into a snake-cased `bridge` sub-object.
   *
   * This is the transport half of the probe loop zillow/redfin/homes
   * had duplicated verbatim in `src/tools/healthcheck.ts`. The MCP
   * supplies its own probe call (`(path) => client.fetchHtml(path)`)
   * and probe path (e.g. `'/robots.txt'`); the tool registration and
   * the site-specific plain-English hint text STAY in the consumer.
   *
   * `bridgeHealth()` is read AFTER the probe so its freshness counters
   * (`lastSuccessAt` / `consecutiveFailures` / …) reflect this very
   * round-trip rather than a stale pre-probe snapshot.
   */
  async runProbe(
    fetchFn: (path: string) => Promise<unknown>,
    probePath: string,
  ): Promise<BridgeProbeResult> {
    const start = Date.now();
    let ok = false;
    let error: BridgeProbeResult['error'];
    try {
      await fetchFn(probePath);
      ok = true;
    } catch (e) {
      error = {
        kind: classifyBridgeError(e),
        message: e instanceof Error ? e.message : String(e),
      };
    }
    const elapsed_ms = Date.now() - start;
    // Read after the probe so the freshness counters include this call.
    const health = this.bridgeHealth();
    return {
      ok,
      elapsed_ms,
      bridge: {
        role: health.role,
        port: health.port,
        server_version: health.serverVersion,
        fetch_timeout_ms: health.fetchTimeoutMs,
        last_success_at: health.lastSuccessAt,
        last_failure_at: health.lastFailureAt,
        last_failure_reason: health.lastFailureReason,
        consecutive_failures: health.consecutiveFailures,
        session_state: health.session.state,
        pending_pair_code: health.session.pairCode,
        extension_connected: health.session.extensionConnected,
        last_extension_message_at: health.lastExtensionMessageAt,
        unavailable_capabilities: health.session.unavailableCapabilities,
        platform: health.session.platform,
      },
      ...(error ? { error } : {}),
    };
  }

  /**
   * Read the user's cookies for the chosen domain.
   *
   * Requires `'read_cookies'` in `FetchproxyServerOpts.capabilities`.
   * Throws a developer-facing `Error` at the call site if the MCP did
   * not declare the capability — this is a programming mistake, not a
   * runtime condition.
   *
   * The returned string is semicolon-separated `k=v` pairs. With `keys`
   * (each in the declared `cookieKeys`), the extension reads each name via
   * `chrome.cookies.get`, which INCLUDES HttpOnly cookies — the login
   * session cookie among them; that is what cookie-session MCPs use it
   * for. Without `keys` (legacy), it is the tab's `document.cookie`, which
   * omits HttpOnly cookies. See docs/SECURITY.md §T-cookie-exfil.
   *
   * Throws `FetchproxyProtocolError` if the bridge could not deliver
   * the request (no signed-in tab, extension offline, etc.).
   */
  async readCookies(
    opts: { domain?: string; subdomain?: string; keys?: string[]; path?: string } = {},
  ): Promise<string> {
    if (!this.opts.capabilities.includes('read_cookies')) {
      throw new Error(
        'FetchproxyServer.readCookies(): MCP did not declare "read_cookies" in capabilities — add it to FetchproxyServerOpts.capabilities to enable this verb',
      );
    }
    // 0.5.3+: lazy connect — see the doc comment on `ensureConnected`.
    await this.ensureConnected();
    this.throwIfPendingPair();
    if (opts.subdomain !== undefined) assertSubdomainLabel(opts.subdomain);
    const baseDomain = this.resolveBaseDomain(opts.domain);
    const host = opts.subdomain ? `${opts.subdomain}.${baseDomain}` : baseDomain;
    const id = this.nextRequestId++;
    let inner: InnerFrame;
    if (opts.keys !== undefined) {
      // 0.3.0 shape: origin + keys → values. Enforce keys ⊆ declared
      // cookieKeys at the call site (gate #1). Extension re-checks on
      // its end (gate #2).
      this.assertScopeSubset(opts.keys, this.opts.cookieKeys, 'cookieKeys');
      const cookiePath = normalizeCookiePath(opts.path);
      const initV3: ReadCookiesInitV3 = {
        // Origin stays BARE. The path travels as its own validated field —
        // `assertHttpsOriginOnly` deliberately refuses a path here so one
        // cannot be used to re-point the read past the domain gate.
        origin: `https://${host}`,
        keys: [...opts.keys],
        ...(cookiePath !== undefined ? { path: cookiePath } : {}),
      };
      inner = { type: 'request', id, op: 'read_cookies', init: initV3 };
    } else {
      // Legacy 0.2.0 shape — kept for back-compat with callers that
      // don't pass `keys`. The extension routes this through the
      // document.cookie path (non-HttpOnly only).
      const tabUrl = `https://${host}/`;
      inner = { type: 'request', id, op: 'read_cookies', init: { tabUrl } };
    }
    const pending = this.guardPending(
      new Promise<ReadCookiesResult | ReadCookiesResultError>((resolve) => {
        this.pendingReadCookies.set(id, resolve);
      }),
    );
    await this.sendInnerFrame(inner);
    const result = await this._withVerbTimeout(
      pending,
      this.pendingReadCookies,
      id,
      `https://${host}`,
    );
    if (!result.ok) {
      throw protocolErrorFrom(result.error);
    }
    return result.cookies;
  }

  /**
   * 1.12.0+: overwrite the value of cookies this MCP already declares.
   *
   * The bridge's only write verb, and it exists for one failure class. Sites
   * that ROTATE a credential cookie hand back a new value on every refresh; if
   * the MCP refreshes and keeps the result to itself, the copy in the browser's
   * cookie jar is dead, and the user gets signed out of a tab they never
   * touched — usually reported to them as "inactivity". Writing the rotated
   * value back is the only thing that repairs it.
   *
   * Requires `'write_cookies'` in capabilities, which the user approves at pair
   * time as its own line. Every name must ALSO be in declared `cookieKeys`: a
   * write can never reach a cookie the MCP was not already trusted to read, so
   * granting it cannot widen which cookies are in play — only what may be done
   * to the ones already listed.
   *
   * The extension refuses the whole request unless every named cookie already
   * exists; this refreshes a value in place and deliberately cannot author new
   * cookies. Returns the names actually written.
   */
  async writeCookies(opts: {
    cookies: Record<string, string>;
    domain?: string;
    subdomain?: string;
    path?: string;
  }): Promise<string[]> {
    if (!this.opts.capabilities.includes('write_cookies')) {
      throw new Error(
        'FetchproxyServer.writeCookies(): MCP did not declare "write_cookies" in capabilities — add it to FetchproxyServerOpts.capabilities to enable this verb',
      );
    }
    const names = Object.keys(opts.cookies);
    if (names.length === 0) {
      throw new Error('FetchproxyServer.writeCookies(): no cookies given');
    }
    await this.ensureConnected();
    this.throwIfPendingPair();
    if (opts.subdomain !== undefined) assertSubdomainLabel(opts.subdomain);
    const baseDomain = this.resolveBaseDomain(opts.domain);
    const host = opts.subdomain ? `${opts.subdomain}.${baseDomain}` : baseDomain;
    // Gate #1 (the extension re-checks as gate #2): names ⊆ declared cookieKeys.
    this.assertScopeSubset(names, this.opts.cookieKeys, 'cookieKeys');
    const cookiePath = normalizeCookiePath(opts.path);
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op: 'write_cookies',
      init: {
        // Bare origin, same invariant as the read path: a path must never be
        // able to move the request past the domain gate.
        origin: `https://${host}`,
        cookies: Object.entries(opts.cookies).map(([name, value]) => ({ name, value })),
        ...(cookiePath !== undefined ? { path: cookiePath } : {}),
      },
    };
    const pending = this.guardPending(
      new Promise<string[]>((resolve, reject) => {
        this.pendingWriteCookies.set(id, { resolve, reject });
      }),
    );
    await this.sendInnerFrame(inner);
    return this._withVerbTimeout(
      pending,
      this.pendingWriteCookies,
      id,
      `https://${host}`,
      undefined,
      // A write: never re-sent after an ambiguous timeout.
      false,
    );
  }

  /**
   * 0.3.0+: read declared localStorage keys from the user's signed-in
   * tab. Requires `'read_local_storage'` in capabilities AND each key
   * to be in declared `localStorageKeys`. Returns a `Record<string, string>`
   * including only keys that exist in storage.
   *
   * 0.4.0+: optional `pointers` map. Each entry `{ outputKey: { storageKey, jsonPointer } }`
   * extracts a node from the JSON-parsed value at `storageKey`. The
   * `(storageKey, jsonPointer)` pair must match a declared
   * `localStoragePointers` entry on the server hello.
   */
  async readLocalStorage(opts: {
    domain?: string;
    subdomain?: string;
    keys: string[];
    pointers?: Record<string, { storageKey: string; jsonPointer: string }>;
  }): Promise<Record<string, string>> {
    return this.readStorageImpl(
      'read_local_storage',
      this.opts.localStorageKeys,
      this.opts.localStoragePointers,
      opts,
      'localStorageKeys',
      'localStoragePointers',
    );
  }

  /**
   * 0.3.0+: read declared sessionStorage keys. Identical shape to
   * `readLocalStorage` but against sessionStorage.
   */
  async readSessionStorage(opts: {
    domain?: string;
    subdomain?: string;
    keys: string[];
    pointers?: Record<string, { storageKey: string; jsonPointer: string }>;
  }): Promise<Record<string, string>> {
    return this.readStorageImpl(
      'read_session_storage',
      this.opts.sessionStorageKeys,
      this.opts.sessionStoragePointers,
      opts,
      'sessionStorageKeys',
      'sessionStoragePointers',
    );
  }

  private async readStorageImpl(
    op: 'read_local_storage' | 'read_session_storage',
    declaredKeys: string[],
    declaredPointers: StoragePointerDecl[],
    opts: {
      domain?: string;
      subdomain?: string;
      keys: string[];
      pointers?: Record<string, { storageKey: string; jsonPointer: string }>;
    },
    declLabel: string,
    pointersDeclLabel: string,
  ): Promise<Record<string, string>> {
    if (!this.opts.capabilities.includes(op)) {
      throw new Error(
        `FetchproxyServer.${op === 'read_local_storage' ? 'readLocalStorage' : 'readSessionStorage'}(): MCP did not declare ${JSON.stringify(op)} in capabilities`,
      );
    }
    // 0.5.3+: lazy connect — see the doc comment on `ensureConnected`.
    await this.ensureConnected();
    this.throwIfPendingPair();
    if (!Array.isArray(opts.keys) || opts.keys.length === 0) {
      throw new Error(`FetchproxyServer.${op}: opts.keys must be a non-empty array`);
    }
    this.assertScopeSubset(opts.keys, declaredKeys, declLabel);
    if (opts.pointers) {
      for (const [outputKey, p] of Object.entries(opts.pointers)) {
        const match = declaredPointers.find(
          (d) => d.key === p.storageKey && d.jsonPointer === p.jsonPointer,
        );
        if (!match) {
          throw new Error(
            `FetchproxyServer.${op}: pointer (${JSON.stringify(p.storageKey)}, ${JSON.stringify(p.jsonPointer)}) for outputKey=${JSON.stringify(outputKey)} not in declared ${pointersDeclLabel}`,
          );
        }
        if (!opts.keys.includes(p.storageKey)) {
          throw new Error(
            `FetchproxyServer.${op}: pointer storageKey ${JSON.stringify(p.storageKey)} not in opts.keys`,
          );
        }
      }
    }
    if (opts.subdomain !== undefined) assertSubdomainLabel(opts.subdomain);
    const baseDomain = this.resolveBaseDomain(opts.domain);
    const host = opts.subdomain ? `${opts.subdomain}.${baseDomain}` : baseDomain;
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op,
      init: {
        origin: `https://${host}`,
        keys: [...opts.keys],
        ...(opts.pointers ? { pointers: { ...opts.pointers } } : {}),
      },
    };
    const pending = this.guardPending(
      new Promise<Record<string, string>>((resolve, reject) => {
        this.pendingStorage.set(id, { resolve, reject });
      }),
    );
    await this.sendInnerFrame(inner);
    return this._withVerbTimeout(pending, this.pendingStorage, id, `https://${host}`);
  }

  /**
   * 0.3.0+: snapshot the next outgoing request's named header. Single-
   * shot: the extension registers a one-time `webRequest` listener
   * filtered on `https://${host}${path ?? '/*'}`, captures the named
   * header on the first match, removes itself, and resolves with the
   * value. Times out after `timeoutMs` (default 30s on the extension).
   *
   * `(host, path?, headerName)` must match a declared entry in
   * `FetchproxyServerOpts.captureHeaders` (omitted path ≡ `/*`).
   */
  async captureRequestHeader(opts?: {
    host?: string;
    path?: string;
    headerName?: string;
    timeoutMs?: number;
  }): Promise<string> {
    if (!this.opts.capabilities.includes('capture_request_header')) {
      throw new Error(
        'FetchproxyServer.captureRequestHeader(): MCP did not declare "capture_request_header" in capabilities',
      );
    }
    // 0.5.3+: lazy connect — see the doc comment on `ensureConnected`.
    await this.ensureConnected();
    this.throwIfPendingPair();
    // 0.8.0+: resolve to the declared entry. If the caller supplied
    // both host + headerName, require a declared match (omitted path ≡
    // `/*`). If neither is supplied, default to the sole declared
    // entry; throw if 0 or >1 are declared so the ambiguity surfaces at
    // the call site, not silently as the wrong capture. Supplying only
    // one of the pair is rejected — it would otherwise silently pair
    // against a different declared entry.
    const decls = this.opts.captureHeaders;
    const normPath = (p: string | undefined): string => p ?? '/*';
    let resolved: CaptureHeaderDecl;
    if (opts?.host !== undefined && opts?.headerName !== undefined) {
      const found = decls.find(
        (d) =>
          d.host === opts.host &&
          normPath(d.path) === normPath(opts.path) &&
          d.headerName === opts.headerName,
      );
      if (!found) {
        throw new Error(
          `FetchproxyServer.captureRequestHeader: (host=${JSON.stringify(opts.host)}, path=${JSON.stringify(normPath(opts.path))}, headerName=${JSON.stringify(opts.headerName)}) not declared in captureHeaders`,
        );
      }
      resolved = found;
    } else if (opts?.host === undefined && opts?.headerName === undefined) {
      if (decls.length === 0) {
        throw new Error(
          'FetchproxyServer.captureRequestHeader: no captureHeaders declared on this server — declare at least one entry in FetchproxyServerOpts.captureHeaders, or pass {host, headerName} explicitly',
        );
      }
      if (decls.length > 1) {
        const list = decls
          .map((d) => `${JSON.stringify(d.host)}${JSON.stringify(normPath(d.path))}/${JSON.stringify(d.headerName)}`)
          .join(', ');
        throw new Error(
          `FetchproxyServer.captureRequestHeader: multiple captureHeaders declared (${decls.length}: ${list}); pass {host, headerName} to disambiguate`,
        );
      }
      resolved = decls[0]!;
    } else {
      throw new Error(
        'FetchproxyServer.captureRequestHeader: pass both host AND headerName, or neither (which defaults to the single declared entry)',
      );
    }
    const callOpts = { ...resolved, ...(opts?.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}) };
    return this.withLazyRevive(
      'capture_request_header',
      `https://${resolved.host}${resolved.path ?? '/*'}`,
      () => this._captureRequestHeaderOnce(callOpts),
    );
  }

  private async _captureRequestHeaderOnce(opts: {
    host: string;
    path?: string;
    headerName: string;
    timeoutMs?: number;
  }): Promise<string> {
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op: 'capture_request_header',
      init: {
        host: opts.host,
        ...(opts.path !== undefined ? { path: opts.path } : {}),
        headerName: opts.headerName,
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      },
    };
    const pending = this.guardPending(
      new Promise<string>((resolve, reject) => {
        this.pendingCapture.set(id, { resolve, reject });
      }),
    );
    await this.sendInnerFrame(inner);
    return this._withVerbTimeout(
      pending,
      this.pendingCapture,
      id,
      `https://${opts.host}${opts.path ?? '/*'}`,
      // #237: this GOVERNS the deadline (window + reply grace, floored at the
      // transport bound). Under #277 it did not, and was passed only so the
      // timeout could name the number that actually fired.
      opts.timeoutMs,
    );
  }

  /**
   * Snapshot the redirect target URL of the next request the browser
   * makes to `(host, path?)`. Single-shot: the extension registers a
   * one-time `chrome.webRequest.onBeforeRedirect` listener filtered on
   * `https://${host}${path ?? '/*'}`, captures `details.redirectUrl` on
   * the first match, removes itself, and resolves with the URL. Times out
   * after `timeoutMs` (default 30s on the extension).
   *
   * Use case: a Cloudflare-walled endpoint that 302-redirects cross-origin
   * to a presigned URL — a page-level fetch sees only an opaque redirect,
   * but `onBeforeRedirect` exposes the target. Capture is limited to the
   * MCP's own declared `domains`; no per-entry declared scope is required.
   */
  async captureRedirect(opts: {
    host: string;
    path?: string;
    timeoutMs?: number;
  }): Promise<string> {
    if (!this.opts.capabilities.includes('capture_redirect')) {
      throw new Error(
        'FetchproxyServer.captureRedirect(): MCP did not declare "capture_redirect" in capabilities',
      );
    }
    // 0.5.3+: lazy connect — see the doc comment on `ensureConnected`.
    await this.ensureConnected();
    this.throwIfPendingPair();
    return this.withLazyRevive(
      'capture_redirect',
      `https://${opts.host}${opts.path ?? '/*'}`,
      () => this._captureRedirectOnce(opts),
    );
  }

  private async _captureRedirectOnce(opts: {
    host: string;
    path?: string;
    timeoutMs?: number;
  }): Promise<string> {
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op: 'capture_redirect',
      init: {
        host: opts.host,
        ...(opts.path !== undefined ? { path: opts.path } : {}),
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      },
    };
    const pending = this.guardPending(
      new Promise<string>((resolve, reject) => {
        this.pendingRedirect.set(id, { resolve, reject });
      }),
    );
    await this.sendInnerFrame(inner);
    return this._withVerbTimeout(
      pending,
      this.pendingRedirect,
      id,
      `https://${opts.host}${opts.path ?? '/*'}`,
      // #237: this GOVERNS the deadline (window + reply grace, floored at the
      // transport bound). Under #277 it did not, and was passed only so the
      // timeout could name the number that actually fired.
      opts.timeoutMs,
    );
  }

  /**
   * Download `url` through the BROWSER's own network stack via
   * `chrome.downloads` (real cookies + TLS/JA3 fingerprint). Unlike a
   * page-level `fetch()` (cors mode), this clears a Cloudflare bot-challenge
   * on the endpoint and follows the cross-origin redirect to the final file.
   * Resolves the saved local file path + size; the bridge is loopback-only /
   * single-host, so the MCP reads the bytes from the same disk. Requires
   * `'download'` in capabilities and the `url` host to be a declared `domain`.
   */
  async download(opts: {
    url: string;
    filename?: string;
    timeoutMs?: number;
  }): Promise<DownloadResult> {
    if (!this.opts.capabilities.includes('download')) {
      throw new Error(
        'FetchproxyServer.download(): MCP did not declare "download" in capabilities',
      );
    }
    // Fail fast on an out-of-domain URL (mirrors request()) — a clean local
    // error rather than a full bridge round-trip that the extension rejects.
    assertUrlInDomains('download url', opts.url, this.opts.domains);
    await this.ensureConnected();
    this.throwIfPendingPair();
    return this.withLazyRevive('download', opts.url, () => this._downloadOnce(opts));
  }

  /**
   * B-QUAL-1: the lazy-revive policy for the throwing verbs
   * (`capture_request_header`, `capture_redirect`, `download`), in one place.
   * Runs `once`; on the SW-eviction symptom (`content_script_unreachable` —
   * the request provably never reached a tab, so re-sending is safe) stamps
   * the eviction counter, waits `bridgeReviveDelayMs` and retries once, then
   * surfaces a `FetchproxyBridgeDownError`. Every other error is recorded and
   * rethrown untouched. `fetch()` keeps its own envelope-shaped variant.
   */
  private async withLazyRevive<T>(
    op: 'capture_request_header' | 'capture_redirect' | 'download',
    url: string,
    once: () => Promise<T>,
  ): Promise<T> {
    const isSwDown = (e: unknown): boolean =>
      e instanceof FetchproxyProtocolError &&
      classifyFetchError(e.message) === 'content_script_unreachable';
    const bridgeDown = (e: unknown, retryAttempted: boolean): FetchproxyBridgeDownError => {
      this.recordFailure(`${op} bridge-down: ${(e as Error).message}`);
      return new FetchproxyBridgeDownError({
        originalError: (e as Error).message,
        retryAttempted,
        op,
        url,
        role: this.role,
        port: this.opts.port,
      });
    };
    try {
      const result = await once();
      this.recordSuccess();
      return result;
    } catch (err) {
      if (!isSwDown(err)) {
        this.recordFailure(`${op}: ${(err as Error).message ?? String(err)}`);
        throw err;
      }
      // 0.10.0+ (#73): the symptom is the eviction signal, whether or not
      // the retry is enabled.
      this.lastEvictionDetectedAt = Date.now();
      const reviveMs = this.opts.bridgeReviveDelayMs ?? 0;
      if (reviveMs <= 0) throw bridgeDown(err, false);
      // 0.8.0+: lazy-revive — give Chrome a moment to wake the SW.
      this.lazyReviveAttempts += 1;
      await new Promise((r) => setTimeout(r, reviveMs));
      try {
        const result = await once();
        this.lazyReviveSuccesses += 1;
        this.recordSuccess();
        return result;
      } catch (retryErr) {
        if (!isSwDown(retryErr)) {
          this.recordFailure(`${op}: ${(retryErr as Error).message ?? String(retryErr)}`);
          throw retryErr;
        }
        throw bridgeDown(retryErr, true);
      }
    }
  }

  private async _downloadOnce(opts: {
    url: string;
    filename?: string;
    timeoutMs?: number;
  }): Promise<DownloadResult> {
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op: 'download',
      init: {
        url: opts.url,
        ...(opts.filename !== undefined ? { filename: opts.filename } : {}),
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      },
    };
    const pending = this.guardPending(
      new Promise<DownloadResult>((resolve, reject) => {
        this.pendingDownload.set(id, { resolve, reject });
      }),
    );
    await this.sendInnerFrame(inner);
    return this._withVerbTimeout(
      pending,
      this.pendingDownload,
      id,
      opts.url,
      // `download` takes a per-call timeoutMs like the two capture verbs, so
      // it is governed by it like them (#237). It used to hit the identical
      // CAP and need the identical explanation; missing it then was the point
      // of #279 — "both verbs" was counted off the two call sites in view
      // rather than off the type. Three is still the number.
      opts.timeoutMs,
      // A second download saves a duplicate "file (1)".
      false,
    );
  }

  /**
   * 0.4.0+: read declared IndexedDB keys from the user's signed-in
   * tab. Requires `'read_indexed_db'` in capabilities AND the
   * `(database, store, keys)` triple to subset-match a declared
   * `indexedDbScopes` entry on the same origin.
   *
   * Returns a `Record<string, unknown>` of the JSON-typed values, with
   * missing keys omitted. Throws `FetchproxyProtocolError` on bridge
   * failures (no tab, extension offline, etc.) and a plain `Error`
   * on developer mistakes (undeclared capability, undeclared scope).
   */
  async readIndexedDb(opts: {
    domain?: string;
    subdomain?: string;
    database: string;
    store: string;
    keys: string[];
  }): Promise<Record<string, unknown>> {
    if (!this.opts.capabilities.includes('read_indexed_db')) {
      throw new Error(
        'FetchproxyServer.readIndexedDb(): MCP did not declare "read_indexed_db" in capabilities',
      );
    }
    // 0.5.3+: lazy connect — see the doc comment on `ensureConnected`.
    await this.ensureConnected();
    this.throwIfPendingPair();
    if (!Array.isArray(opts.keys) || opts.keys.length === 0) {
      throw new Error('FetchproxyServer.readIndexedDb: opts.keys must be a non-empty array');
    }
    if (opts.subdomain !== undefined) assertSubdomainLabel(opts.subdomain);
    const baseDomain = this.resolveBaseDomain(opts.domain);
    const host = opts.subdomain ? `${opts.subdomain}.${baseDomain}` : baseDomain;
    const origin = `https://${host}`;
    // Find the matching declared scope. Must be exact on (origin,
    // database, store); keys must be a subset.
    const decl = this.opts.indexedDbScopes.find(
      (d) => d.origin === origin && d.database === opts.database && d.store === opts.store,
    );
    if (!decl) {
      throw new Error(
        `FetchproxyServer.readIndexedDb: (origin=${origin}, database=${JSON.stringify(opts.database)}, store=${JSON.stringify(opts.store)}) not declared in indexedDbScopes`,
      );
    }
    this.assertScopeSubset(opts.keys, decl.keys, 'indexedDbScopes.keys');
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op: 'read_indexed_db',
      init: {
        origin,
        database: opts.database,
        store: opts.store,
        keys: [...opts.keys],
      },
    };
    const pending = this.guardPending(
      new Promise<Record<string, unknown>>((resolve, reject) => {
        this.pendingIdb.set(id, { resolve, reject });
      }),
    );
    await this.sendInnerFrame(inner);
    return this._withVerbTimeout(pending, this.pendingIdb, id, origin);
  }

  /**
   * 1.4.0+: read declared DOM values from the user's signed-in tab.
   * Requires `'read_dom'` in capabilities AND every requested `name` to
   * match a declared `domSelectors` entry. The extension reads each
   * declared selector from the matched tab's DOM (isolated-world
   * `querySelector`, value or attribute) — no page-JS execution.
   *
   * Returns a `Record<string, string>` of `name → value`, with names
   * whose element (or attribute) was absent omitted. Throws
   * `FetchproxyProtocolError` on bridge failures and a plain `Error` on
   * developer mistakes (undeclared capability, undeclared name).
   */
  async readDom(opts: {
    domain?: string;
    subdomain?: string;
    names: string[];
  }): Promise<Record<string, string>> {
    if (!this.opts.capabilities.includes('read_dom')) {
      throw new Error(
        'FetchproxyServer.readDom(): MCP did not declare "read_dom" in capabilities',
      );
    }
    await this.ensureConnected();
    this.throwIfPendingPair();
    if (!Array.isArray(opts.names) || opts.names.length === 0) {
      throw new Error('FetchproxyServer.readDom: opts.names must be a non-empty array');
    }
    this.assertScopeSubset(
      opts.names,
      this.opts.domSelectors.map((d) => d.name),
      'domSelectors',
    );
    if (opts.subdomain !== undefined) assertSubdomainLabel(opts.subdomain);
    const baseDomain = this.resolveBaseDomain(opts.domain);
    const host = opts.subdomain ? `${opts.subdomain}.${baseDomain}` : baseDomain;
    const origin = `https://${host}`;
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op: 'read_dom',
      init: { origin, names: [...opts.names] },
    };
    const pending = this.guardPending(
      new Promise<Record<string, string>>((resolve, reject) => {
        this.pendingStorage.set(id, { resolve, reject });
      }),
    );
    await this.sendInnerFrame(inner);
    return this._withVerbTimeout(pending, this.pendingStorage, id, origin);
  }

  /**
   * 3.1.0+: read a declared REPEATED DOM structure from the user's
   * signed-in tab. Requires `'read_dom_list'` in capabilities AND `name` to
   * match a declared `domListSelectors` entry. The extension resolves the
   * entry's `itemSelector` via `document.querySelectorAll` in the matched
   * tab's DOM (isolated world), then resolves each declared field against
   * every matched item in turn — no page-JS execution, same as `readDom`.
   *
   * Returns one row per matched item, in document order, truncated to the
   * entry's declared `maxItems` when set. A field absent on a given item is
   * omitted from that item's row (the row itself is still returned). Throws
   * `FetchproxyProtocolError` on bridge failures and a plain `Error` on
   * developer mistakes (undeclared capability, undeclared name).
   *
   * Reads only what is CURRENTLY rendered — a virtualized or lazily-loaded
   * list returns only its visible rows. A caller that needs more scrolls
   * the list (out of band) and calls again.
   */
  async readDomList(opts: {
    domain?: string;
    subdomain?: string;
    name: string;
  }): Promise<Record<string, string>[]> {
    if (!this.opts.capabilities.includes('read_dom_list')) {
      throw new Error(
        'FetchproxyServer.readDomList(): MCP did not declare "read_dom_list" in capabilities',
      );
    }
    await this.ensureConnected();
    this.throwIfPendingPair();
    if (typeof opts.name !== 'string' || opts.name.length === 0) {
      throw new Error('FetchproxyServer.readDomList: opts.name must be a non-empty string');
    }
    this.assertScopeSubset(
      [opts.name],
      this.opts.domListSelectors.map((d) => d.name),
      'domListSelectors',
    );
    if (opts.subdomain !== undefined) assertSubdomainLabel(opts.subdomain);
    const baseDomain = this.resolveBaseDomain(opts.domain);
    const host = opts.subdomain ? `${opts.subdomain}.${baseDomain}` : baseDomain;
    const origin = `https://${host}`;
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op: 'read_dom_list',
      init: { origin, name: opts.name },
    };
    const pending = this.guardPending(
      new Promise<Record<string, string>[]>((resolve, reject) => {
        this.pendingDomList.set(id, { resolve, reject });
      }),
    );
    await this.sendInnerFrame(inner);
    return this._withVerbTimeout(pending, this.pendingDomList, id, origin);
  }

  /**
   * 1.x+: run a declared GraphQL operation through the page's own Apollo
   * client (`window.__APOLLO_CLIENT__`) in the signed-in tab's MAIN world.
   * Requires `'graphql'` in capabilities AND `name` to match a declared
   * `graphqlOps` entry. The extension resolves `name` → `operationName` →
   * the live DocumentNode the page already observed, then invokes
   * `client.query({ query, variables })` — the site's own request path, so
   * per-request bot telemetry (Akamai etc.) runs automatically.
   *
   * Returns the GraphQL `data` object on success (shape is
   * operation-specific; the caller narrows). Throws a plain `Error` on
   * developer mistakes (undeclared capability, undeclared name) and a
   * descriptive `Error` on the `ok:false` bridge path — which includes the
   * typed "operation not yet observed on this tab" case (open the site's
   * page and retry).
   */
  async graphqlQuery(opts: {
    name: string;
    variables: Record<string, unknown>;
    tabUrl?: string;
    /**
     * Mark this operation safe to send again after a timeout or a host loss.
     * Default `false`: a declared operation may be a MUTATION, and the server
     * only holds its name — the document lives in the page — so it cannot
     * tell. Pass `true` for an operation you know is a read-only query.
     */
    retryOnTimeout?: boolean;
  }): Promise<unknown> {
    if (!this.opts.capabilities.includes('graphql')) {
      throw new Error(
        'FetchproxyServer.graphqlQuery(): MCP did not declare "graphql" in capabilities',
      );
    }
    if (typeof opts.name !== 'string' || opts.name.length === 0) {
      throw new Error('FetchproxyServer.graphqlQuery: opts.name must be a non-empty string');
    }
    const declaredNames = this.opts.graphqlOps.map((d) => d.name);
    if (!declaredNames.includes(opts.name)) {
      throw new Error(
        `FetchproxyServer.graphqlQuery: operation ${JSON.stringify(opts.name)} not in declared graphqlOps [${declaredNames
          .map((n) => JSON.stringify(n))
          .join(', ')}]`,
      );
    }
    await this.ensureConnected();
    this.throwIfPendingPair();
    const id = this.nextRequestId++;
    const inner: InnerFrame = {
      type: 'request',
      id,
      op: 'graphql_query',
      init: {
        name: opts.name,
        variables: opts.variables,
        ...(opts.tabUrl !== undefined ? { tabUrl: opts.tabUrl } : {}),
      },
    };
    const pending = this.guardPending(
      new Promise<unknown>((resolve, reject) => {
        this.pendingGraphql.set(id, { resolve, reject });
      }),
    );
    const retrySafe = opts.retryOnTimeout === true;
    await this.sendInnerFrame(inner, { resendable: retrySafe });
    return this._withVerbTimeout(
      pending,
      this.pendingGraphql,
      id,
      opts.name,
      undefined,
      retrySafe,
    );
  }

  private assertScopeSubset(
    requested: readonly string[],
    declared: readonly string[],
    label: string,
  ): void {
    // 0.4.0: declared array may contain trailing-* glob patterns
    // (e.g. `feh--*`). `undeclaredKeys` handles literal + glob match
    // uniformly so the call-site error message is the same shape.
    const undeclared = undeclaredKeys(requested, declared);
    if (undeclared.length > 0) {
      throw new Error(
        `FetchproxyServer: requested key(s) [${undeclared
          .map((k) => JSON.stringify(k))
          .join(', ')}] not in declared ${label} [${declared.map((k) => JSON.stringify(k)).join(', ')}]`,
      );
    }
  }

  private resolveBaseDomain(domain: string | undefined): string {
    if (domain !== undefined) {
      if (!this.opts.domains.includes(domain)) {
        const declared = this.opts.domains.map((d) => JSON.stringify(d)).join(', ');
        throw new Error(
          `FetchproxyServer: opts.domain ${JSON.stringify(domain)} is not in the declared domains [${declared}]`,
        );
      }
      return domain;
    }
    if (this.opts.domains.length === 1) {
      // Safe: length-checked above. Non-null assertion is required because
      // noUncheckedIndexedAccess types this as `string | undefined`.
      return this.opts.domains[0]!;
    }
    const declared = this.opts.domains.map((d) => JSON.stringify(d)).join(', ');
    throw new Error(
      `FetchproxyServer: this MCP declared multiple domains [${declared}] — pass { domain: '<one of them>' } on every per-call request`,
    );
  }

  private applyJsonDefaults(opts: BodylessRequestOpts): BodylessRequestOpts {
    if (Object.prototype.hasOwnProperty.call(opts, 'expectStatus')) return opts;
    return { ...opts, expectStatus: [...DEFAULT_JSON_OK_STATUSES] };
  }

  private hasContentType(headers: Record<string, string>): boolean {
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === 'content-type') return true;
    }
    return false;
  }

  private onInner(inner: InnerFrame): void {
    if (inner.type !== 'response') return;
    this.resendable.delete(inner.id);
    // 0.8.0+ (#23 ask 4): every response frame counts as extension
    // liveness, regardless of which awaiter it routes to.
    this.lastExtensionMessageAt = Date.now();
    // Inner request ids are unique across both pending maps. Look up the
    // right one by the id rather than by op: an error response (`ok: false`)
    // for a read_cookies request may carry no op echo, and we still need
    // to wake the right awaiter.
    const fetchCb = this.pending.get(inner.id);
    if (fetchCb) {
      this.pending.delete(inner.id);
      if (inner.ok) {
        // Either a fetch response (with status/url/body) or, in theory, a
        // read_cookies one — but read_cookies ids are in the other map, so
        // anything that lands here is a fetch.
        // The id-routed pending maps own dispatch, so anything that lands
        // here is supposed to be a fetch response. Defensively reject any
        // non-fetch op echo so a wire-misroute can't smuggle a storage /
        // capture payload into a fetch awaiter.
        if (inner.op === undefined || inner.op === 'fetch') {
          fetchCb({
            ok: true,
            status: inner.status,
            url: inner.url,
            body: inner.body,
            // #460: carried only when present, so a text answer's envelope
            // has exactly the keys it always had.
            ...(inner.bodyEncoding !== undefined ? { bodyEncoding: inner.bodyEncoding } : {}),
            ...(inner.headers !== undefined ? { headers: { ...inner.headers } } : {}),
            retryAttempted: false,
          });
        } else {
          const error = `unexpected ${inner.op} response on fetch awaiter`;
          fetchCb({
            ok: false,
            error,
            kind: classifyFetchError(error),
            retryAttempted: false,
          });
        }
      } else {
        fetchCb({
          ok: false,
          error: inner.error,
          kind: classifyFetchError(inner.error, inner.code),
          retryAttempted: false,
          ...(inner.code !== undefined ? { code: inner.code } : {}),
        });
      }
      return;
    }
    const storageCb = this.pendingStorage.get(inner.id);
    if (storageCb) {
      this.pendingStorage.delete(inner.id);
      if (inner.ok) {
        if (
          (inner.op === 'read_local_storage' ||
            inner.op === 'read_session_storage' ||
            inner.op === 'read_dom') &&
          inner.values
        ) {
          storageCb.resolve({ ...inner.values });
        } else {
          storageCb.reject(
            new FetchproxyProtocolError(
              `unexpected ${String(inner.op)} response on storage awaiter`,
            ),
          );
        }
      } else {
        storageCb.reject(protocolErrorFrom(inner.error, undefined, inner));
      }
      return;
    }
    const captureCb = this.pendingCapture.get(inner.id);
    if (captureCb) {
      this.pendingCapture.delete(inner.id);
      if (inner.ok) {
        if (inner.op === 'capture_request_header' && typeof inner.value === 'string') {
          captureCb.resolve(inner.value);
        } else {
          captureCb.reject(
            new FetchproxyProtocolError(
              `unexpected ${String(inner.op)} response on capture awaiter`,
            ),
          );
        }
      } else {
        captureCb.reject(protocolErrorFrom(inner.error, 'capture', inner));
      }
      return;
    }
    const redirectCb = this.pendingRedirect.get(inner.id);
    if (redirectCb) {
      this.pendingRedirect.delete(inner.id);
      if (inner.ok) {
        if (inner.op === 'capture_redirect' && typeof inner.value === 'string') {
          redirectCb.resolve(inner.value);
        } else {
          redirectCb.reject(
            new FetchproxyProtocolError(
              `unexpected ${String(inner.op)} response on capture_redirect awaiter`,
            ),
          );
        }
      } else {
        redirectCb.reject(protocolErrorFrom(inner.error, 'capture_redirect', inner));
      }
      return;
    }
    const idbCb = this.pendingIdb.get(inner.id);
    if (idbCb) {
      this.pendingIdb.delete(inner.id);
      if (inner.ok) {
        if (inner.op === 'read_indexed_db' && inner.values) {
          idbCb.resolve({ ...inner.values });
        } else {
          idbCb.reject(
            new FetchproxyProtocolError(
              `unexpected ${String(inner.op)} response on read_indexed_db awaiter`,
            ),
          );
        }
      } else {
        idbCb.reject(protocolErrorFrom(inner.error, undefined, inner));
      }
      return;
    }
    const domListCb = this.pendingDomList.get(inner.id);
    if (domListCb) {
      this.pendingDomList.delete(inner.id);
      if (inner.ok) {
        if (inner.op === 'read_dom_list' && inner.rows) {
          domListCb.resolve(inner.rows.map((row) => ({ ...row })));
        } else {
          domListCb.reject(
            new FetchproxyProtocolError(
              `unexpected ${String(inner.op)} response on read_dom_list awaiter`,
            ),
          );
        }
      } else {
        domListCb.reject(protocolErrorFrom(inner.error, undefined, inner));
      }
      return;
    }
    const downloadCb = this.pendingDownload.get(inner.id);
    if (downloadCb) {
      this.pendingDownload.delete(inner.id);
      if (inner.ok) {
        if (inner.op === 'download' && inner.value && typeof inner.value === 'object') {
          downloadCb.resolve({ ...inner.value });
        } else {
          downloadCb.reject(
            new FetchproxyProtocolError(
              `unexpected ${String(inner.op)} response on download awaiter`,
            ),
          );
        }
      } else {
        downloadCb.reject(protocolErrorFrom(inner.error, 'download', inner));
      }
      return;
    }
    const graphqlCb = this.pendingGraphql.get(inner.id);
    if (graphqlCb) {
      this.pendingGraphql.delete(inner.id);
      if (inner.ok) {
        if (inner.op === 'graphql_query') {
          graphqlCb.resolve(inner.data);
        } else {
          graphqlCb.reject(
            new FetchproxyProtocolError(
              `unexpected ${String(inner.op)} response on graphql_query awaiter`,
            ),
          );
        }
      } else {
        graphqlCb.reject(protocolErrorFrom(inner.error, undefined, inner));
      }
      return;
    }
    const writeCookiesCb = this.pendingWriteCookies.get(inner.id);
    if (writeCookiesCb) {
      this.pendingWriteCookies.delete(inner.id);
      if (inner.ok && inner.op === 'write_cookies') {
        writeCookiesCb.resolve([...inner.written]);
      } else {
        writeCookiesCb.reject(
          inner.ok
            ? protocolErrorFrom('write_cookies response had the wrong op')
            : protocolErrorFrom(inner.error, undefined, inner),
        );
      }
      return;
    }
    const cookiesCb = this.pendingReadCookies.get(inner.id);
    if (cookiesCb) {
      this.pendingReadCookies.delete(inner.id);
      if (inner.ok) {
        if (inner.op === 'read_cookies') {
          // Two response shapes accepted: legacy `cookies: string` (0.2.0
          // extension) and new `values: Record<string,string>` (0.3.0+).
          // Normalize to a string so the public `readCookies(): Promise<string>`
          // surface stays back-compat.
          if (typeof inner.cookies === 'string') {
            cookiesCb({ ok: true, cookies: inner.cookies });
          } else if (inner.values) {
            const joined = Object.entries(inner.values)
              .map(([k, v]) => `${k}=${v}`)
              .join('; ');
            cookiesCb({ ok: true, cookies: joined });
          } else {
            cookiesCb({ ok: false, error: 'read_cookies response carried neither cookies nor values' });
          }
        } else {
          cookiesCb({ ok: false, error: 'unexpected fetch response on read_cookies awaiter' });
        }
      } else {
        cookiesCb({ ok: false, error: inner.error });
      }
    }
  }

  private rejectAllPending(
    reason: string = 'extension disconnected',
    keep: ReadonlySet<number> = new Set(),
  ): void {
    for (const id of this.allPendingIds()) {
      if (!keep.has(id)) this.rejectPendingId(id, reason);
    }
    if (keep.size === 0) this.resendable.clear();
  }

  /** Every request id with a live awaiter, across all op maps. */
  private allPendingIds(): number[] {
    const ids: number[] = [];
    for (const map of this.pendingMaps()) for (const id of map.keys()) ids.push(id);
    return ids;
  }

  private pendingMaps(): Map<number, unknown>[] {
    return [
      this.pending,
      this.pendingReadCookies,
      this.pendingStorage,
      this.pendingWriteCookies,
      this.pendingCapture,
      this.pendingRedirect,
      this.pendingIdb,
      this.pendingDomList,
      this.pendingDownload,
      this.pendingGraphql,
    ];
  }

  private isPendingId(id: number): boolean {
    return this.pendingMaps().some((m) => m.has(id));
  }

  /** Fail the one awaiter registered under `id`, in its own map's shape. */
  private rejectPendingId(id: number, reason: string): void {
    const err = new FetchproxyProtocolError(reason);
    this.resendable.delete(id);
    const fetchCb = this.pending.get(id);
    if (fetchCb) {
      this.pending.delete(id);
      fetchCb({
        ok: false,
        error: err.message,
        kind: classifyFetchError(err.message),
        retryAttempted: false,
      });
      return;
    }
    const cookieCb = this.pendingReadCookies.get(id);
    if (cookieCb) {
      this.pendingReadCookies.delete(id);
      cookieCb({ ok: false, error: err.message });
      return;
    }
    for (const map of [
      this.pendingStorage,
      this.pendingWriteCookies,
      this.pendingCapture,
      this.pendingRedirect,
      this.pendingIdb,
      this.pendingDomList,
      this.pendingDownload,
      this.pendingGraphql,
    ] as Map<number, { reject: (e: Error) => void }>[]) {
      const entry = map.get(id);
      if (entry) {
        map.delete(id);
        entry.reject(err);
        return;
      }
    }
  }

  private noteResendable(inner: InnerRequest): void {
    this.resendable.set(inner.id, inner);
    // Entries normally leave on their response; a request that timed out
    // leaves its entry behind, so prune the stale ones now and then.
    if (this.resendable.size > 256) {
      for (const id of [...this.resendable.keys()]) {
        if (!this.isPendingId(id)) this.resendable.delete(id);
      }
    }
  }

  /**
   * B-BUG-6: the host this peer relayed through has gone — most often a
   * short-lived process (a bootstrap lift, an `fpx` call) that won the
   * election and then closed. Fail only the in-flight requests that may
   * already have run (a non-idempotent fetch, a cookie write, a download);
   * re-elect and send the rest again. The replies to the originals died with
   * the old host, and each re-sent request keeps its awaiter and its
   * original deadline.
   */
  private async recoverFromHostLoss(): Promise<void> {
    const toResend = new Map<number, InnerRequest>();
    for (const [id, inner] of this.resendable) {
      if (this.isPendingId(id)) toResend.set(id, inner);
    }
    this.resendable.clear();
    this.rejectAllPending(
      'fetchproxy: the MCP process holding the bridge port exited or stopped responding while this request was in ' +
        'flight. It was not re-sent because it may already have run in the browser — check ' +
        'before retrying.',
      new Set(toResend.keys()),
    );
    if (toResend.size === 0) return;
    const lost = (id: number, e: unknown): void =>
      this.rejectPendingId(
        id,
        `fetchproxy: the bridge host exited or stopped responding and reconnecting failed: ${
          e instanceof Error ? e.message : String(e)
        }`,
      );
    try {
      await this.ensureConnected();
    } catch (e) {
      for (const id of toResend.keys()) lost(id, e);
      return;
    }
    for (const [id, inner] of toResend) {
      // Timed out (or otherwise settled) while we were reconnecting.
      if (!this.isPendingId(id)) continue;
      try {
        await this.resendInnerFrame(inner);
      } catch (e) {
        lost(id, e);
      }
    }
  }

  /** Send an already-registered request again, keeping its awaiter on failure. */
  private async resendInnerFrame(inner: InnerRequest): Promise<void> {
    if (this.hostHandle) await this.hostHandle.sendOwnInner(inner);
    else if (this.peerHandle) await this.peerHandle.sendInner(inner);
    else throw new Error('no bridge handle after re-election');
    this.noteResendable(inner);
    this.keepAliveForRequest(inner);
  }

  /**
   * 0.5.2+: read the current pair-pending pair code from whichever handle
   * is active, returning null when none is pending. Public verbs call this
   * at the top so that a tool invoked while the bridge is waiting on user
   * approval fails fast with the actionable error rather than hanging on a
   * sealed frame the extension will never process.
   */
  private currentPendingPairCode(): string | null {
    if (this.hostHandle) return this.hostHandle.pendingPairCode();
    if (this.peerHandle) return this.peerHandle.pendingPairCode();
    return null;
  }

  /**
   * 2.5.0: the extension link as {@link BridgeSessionState}, read off
   * whichever handle is live. A pending pair code outranks "extension not
   * seen" because a code could only have come from a `pair-pending` frame
   * the extension sent. Where the extension is KNOWN to be gone (a host's
   * socket closed, a peer told by a 2.5.0+ host) the handle has already
   * dropped the code, so the precedence never lies there (#283).
   *
   * M1 (bridge review 2026-09-10): a code is now only ever present when the
   * handle DERIVED it from both identity pubs, and both handles set and clear
   * that derivation in lockstep with the extension hello — so the precedence
   * has nothing left to decide: a pair code implies the hello, which implies
   * `extensionConnected`. A peer behind a pre-1.12.0 host is relayed no
   * extension hello, cannot derive, and therefore reports
   * `extension_disconnected` with a null code where it used to report the
   * wire's number as `pair_pending` — the honest state for a peer that has
   * never been told an extension is there. That is the trade: a number nobody
   * can check is worse than no number.
   */
  private sessionSnapshot(): BridgeSessionState {
    const handle = this.hostHandle ?? this.peerHandle;
    const pairCode = this.currentPendingPairCode();
    if (!handle || this.role === null) {
      return {
        state: 'not_listening',
        pairCode,
        extensionConnected: false,
        unavailableCapabilities: [],
        features: [],
        platform: null,
      };
    }
    const info = handle.sessionInfo?.() ?? null;
    const extensionConnected = handle.extensionConnected();
    const state: BridgeSessionState['state'] = handle.sessionLinked()
      ? 'linked'
      : pairCode !== null
        ? 'pair_pending'
        : !extensionConnected
          ? 'extension_disconnected'
          : 'no_session';
    return {
      state,
      pairCode,
      extensionConnected,
      unavailableCapabilities: info ? [...info.unavailableCapabilities] : [],
      features: info ? [...info.features] : [],
      platform: info?.platform ?? null,
    };
  }

  /**
   * #418: refuse, before a seq is claimed, a request whose capability the
   * extension said this browser cannot serve. Called by the host / peer
   * handle once the session is ready, so it judges against the list from the
   * hello that session was verified against. Advisory: the list is unsigned,
   * so it may only ever make this MCP refuse MORE — the extension still
   * enforces from its own runtime check for anything that gets through.
   */
  private refuseIfUnavailable(inner: InnerFrame, info: ExtensionSessionInfo | null): void {
    const cap = unavailableCapabilityFor(inner, info);
    if (cap !== null && info !== null) {
      throw new FetchproxyCapabilityUnavailableError(
        capabilityUnavailableMessage(cap, info.platform),
        { capability: cap, platform: info.platform },
      );
    }
    // #460: a request needing a feature the extension did not advertise —
    // a binary fetch to an extension that predates it, which would ignore
    // `responseType` and answer in text. Refused before a seq is claimed.
    const feature = missingFeatureFor(inner, info);
    if (feature !== null) {
      throw new FetchproxyExtensionUpdateRequiredError(
        `the paired ContextMint Bridge extension does not support "${feature}"`,
        { feature },
      );
    }
  }

  /**
   * 0.5.2+: throw `FetchproxyProtocolError` with the actionable pair-code
   * message if the bridge is waiting on user approval. Used by the verb
   * methods (readCookies, readLocalStorage, etc.) that surface errors via
   * thrown exceptions rather than `ok:false` discriminated unions.
   */
  private throwIfPendingPair(): void {
    const code = this.currentPendingPairCode();
    if (code !== null) {
      throw new FetchproxyProtocolError(this.pairingErrorMessage(code));
    }
  }

  /**
   * Shut down the bridge. Host: terminates the WebSocket server and any
   * still-attached extension/peer clients. Peer: closes the upstream
   * connection to the host. Safe to call before `listen()` (no-op) or
   * twice in a row.
   */
  async close(): Promise<void> {
    // 0.13.0+: latch the host-death guard so the peer's WS close (which
    // fires asynchronously, possibly after this method returns) is treated
    // as an intentional shutdown, not a host dying. Re-armed by doConnect().
    this.closing = true;
    this.stopKeepalive();
    this.rejectAllPending();
    // 0.5.3+: if a verb call has triggered `doConnect()` but the handle
    // hasn't been written yet, wait it out before we tear things down.
    // Otherwise `close()` would observe `hostHandle == null`, return
    // without calling its `.close()`, and `doConnect()` would then
    // write `this.hostHandle = <live handle>` after we'd already
    // returned — leaking the socket. Swallow the rejection: if the
    // election itself failed, there's nothing to tear down.
    if (this.connectingPromise) {
      await this.connectingPromise.catch(() => undefined);
    }
    if (this.hostHandle) await this.hostHandle.close();
    if (this.peerHandle) this.peerHandle.close();
    this.hostHandle = null;
    this.peerHandle = null;
    this.role = null;
    // Match the `finally` in `ensureConnected` so a subsequent
    // `listen()` + `connect()` after `close()` doesn't observe a stale
    // promise reference.
    this.connectingPromise = null;
  }
}
