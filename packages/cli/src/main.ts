import { rmSync } from 'node:fs';
import type { bootstrap } from '@fetchproxy/bootstrap';
import { parseCliArgs } from './args.js';
import {
  cliHome, emptyProfile, extensionPinPath, getProfile, identityPath, loadProfiles, saveProfiles,
} from './profiles.js';
import { EXIT, UsageError, printJson, type Io } from './output.js';
import { runFetch, type VerbServerFactory } from './verbs/fetch.js';
import { runRead } from './verbs/read.js';
import { runSession } from './verbs/session.js';
import { runDom } from './verbs/dom.js';
import { runDomList } from './verbs/dom-list.js';
import { runDownload } from './verbs/download.js';
import { runCapture } from './verbs/capture.js';
import { runCaptureRedirect } from './verbs/capture-redirect.js';
import { runGraphql } from './verbs/graphql.js';
import { runWriteCookies } from './verbs/write-cookies.js';
import { runHealth, runPair } from './verbs/health.js';
import { runTrust } from './verbs/trust.js';
import { resolveTimeout, type TimeoutSetting } from './timeout.js';
import { VERSION } from './version.js';

const USAGE = `fpx ${VERSION} — fetchproxy CLI: authenticated fetches through your signed-in browser tab

  fpx profile add <name> --domain <apex> [--domain <apex>]…
  fpx profile declare <name> [--cookie k]… [--local-storage k]… [--session-storage k]… [--capture-header name@host[/path]]… [--dom-selector handle=css]… [--dom-list-selector handle=item-css::field:sel[@attr],…[&max=N]]… [--allow-download] [--allow-cookie-write] [--allow-in-page] [--allow-capture-redirect] [--graphql-op handle=OperationName]…
  fpx profile list | show <name> | remove <name>
  fpx pair -p <name> [--domain <apex>] [--subdomain <label>]
  fpx health -p <name> [--timeout <s>]
  fpx trust list | clear <server-name> | clear --all
  fpx get <url> -p <name> [--json] [-H 'K: V']… [--via-tab <url>] [--in-page] [--no-credentials] [--timeout <s>] [-o <file>]
  fpx post-json <url> <body|@file> -p <name> [--json] [-H …]… [--via-tab <url>] [--in-page] [--no-credentials] [--timeout <s>]
  fpx request <url> -p <name> [-X METHOD] [-H …]… [-d body|@file] [--json] [--via-tab <url>] [--in-page] [--no-credentials] [--timeout <s>] [-o <file>]
  fpx cookies|local-storage|session-storage|indexeddb [keys…] -p <name> [--storage-domain d] [--storage-subdomain s]
  fpx capture [header@host…] -p <name> [--capture-timeout <s>]
  fpx write-cookies <name=value|name=@file…> | --from-stdin -p <name> [--storage-domain d] [--storage-subdomain s]
  fpx capture-redirect <host>[/path] -p <name> [--capture-timeout <s>]
  fpx graphql <handle> -p <name> [--var k=v]… [--via-tab <url>]
  fpx session -p <name> [--storage-domain d] [--storage-subdomain s]
  fpx dom <name…> -p <name> [--storage-domain d] [--storage-subdomain s]
  fpx dom-list <name> -p <name> [--storage-domain d] [--storage-subdomain s]
  fpx download <url> -p <name> [--filename f] [--timeout <s>]

--timeout is how many SECONDS get, post-json, request and download wait for the
answer (default 30; 0 = no limit). FPX_TIMEOUT_MS sets it in the environment, in
MILLISECONDS; the flag wins. The extension keeps fixed limits of its own that
this cannot raise: 20 s with --in-page, 120 s with -o/--output.

--via-tab picks which open tab relays the request. Default: a tab on the
request's own host. Needed for API hosts that serve no page — e.g. fetch
api.example.com through --via-tab https://www.example.com/. Must be on a
declared domain.

-o/--output writes the response BYTES to a file (PDFs, office files, images),
fetched by the extension's background worker — so a file host that sends no
CORS headers still works — and capped at 16 MiB. Needs a ContextMint Bridge
that supports binary fetch; cannot be combined with --via-tab or --in-page.

A cookie value typed on the command line lands in shell history, in ps output
and in /proc/<pid>/cmdline. Keep it off argv: name=@file reads the value from
that file (exactly one trailing newline is stripped), and --from-stdin reads
the whole set from stdin, one name=value per line, values taken literally.

Data on stdout, everything else on stderr.
Exit codes: 0 ok · 1 usage · 2 bridge unavailable · 3 bot wall · 4 upstream HTTP error`;

export interface CliDeps {
  home?: string;
  identityDir?: string;
  /**
   * Where the extension pins live, when that is not the identity directory.
   * Tests that pass only `identityDir` keep the pin beside the
   * identity, which is where a `FETCHPROXY_TRUST_DIR`-less installation
   * writes it.
   */
  trustDir?: string;
  makeServer?: VerbServerFactory;
  /** Where `FPX_TIMEOUT_MS` is read from; `process.env` unless a test says otherwise. */
  env?: Record<string, string | undefined>;
  bootstrapFn?: typeof bootstrap;
  readFile?: (p: string) => string;
  /** The whole of stdin, for `fpx write-cookies --from-stdin`. */
  readStdin?: () => string;
}

const uniqMerge = (base: string[], extra: string[]): string[] => [...new Set([...base, ...extra])];

/** Fill in the environment's timeout where the flag did not set one. */
function withTimeout<T extends { timeout?: TimeoutSetting }>(
  cmd: T, env: Record<string, string | undefined> = process.env,
): T {
  const timeout = resolveTimeout(cmd.timeout, env);
  return timeout === undefined ? cmd : { ...cmd, timeout };
}

export async function runCli(argv: string[], io: Io, deps: CliDeps = {}): Promise<number> {
  const home = deps.home ?? cliHome();
  try {
    const cmd = parseCliArgs(argv, deps.readFile, deps.readStdin);
    switch (cmd.kind) {
      case 'help':
        io.err(USAGE);
        return EXIT.OK;
      case 'version':
        io.out(VERSION);
        return EXIT.OK;
      case 'profile-list': {
        const all = loadProfiles(home);
        for (const [name, p] of Object.entries(all).sort(([a], [b]) => a.localeCompare(b))) {
          io.out(`${name}\t${p.domains.join(',')}`);
        }
        return EXIT.OK;
      }
      case 'profile-show':
        printJson(io, getProfile(cmd.name, home));
        return EXIT.OK;
      case 'profile-add': {
        const all = loadProfiles(home);
        if (all[cmd.name]) {
          throw new UsageError(`profile "${cmd.name}" already exists`,
            `edit its scope with: fpx profile declare ${cmd.name} …`);
        }
        all[cmd.name] = emptyProfile(cmd.domains);
        saveProfiles(all, home);
        io.err(`profile "${cmd.name}" created (${cmd.domains.join(', ')}) — first use will show a pair code`);
        return EXIT.OK;
      }
      case 'profile-declare': {
        const all = loadProfiles(home);
        const p = all[cmd.name];
        if (!p) return runCliUnknownProfile(cmd.name, home);
        p.cookies = uniqMerge(p.cookies, cmd.cookies);
        p.localStorage = uniqMerge(p.localStorage, cmd.localStorage);
        p.sessionStorage = uniqMerge(p.sessionStorage, cmd.sessionStorage);
        for (const decl of cmd.captureHeaders) {
          if (!p.captureHeaders.some((d) => d.headerName === decl.headerName && d.host === decl.host && d.path === decl.path)) {
            p.captureHeaders.push(decl);
          }
        }
        for (const decl of cmd.domSelectors) {
          const existing = p.domSelectors.find((d) => d.name === decl.name);
          if (existing) Object.assign(existing, decl);
          else p.domSelectors.push(decl);
        }
        for (const decl of cmd.domListSelectors) {
          const existing = p.domListSelectors.find((d) => d.name === decl.name);
          if (existing) Object.assign(existing, decl);
          else p.domListSelectors.push(decl);
        }
        if (cmd.download) p.download = true;
        if (cmd.cookieWrite) p.cookieWrite = true;
        if (cmd.inPage) p.inPage = true;
        if (cmd.captureRedirect) p.captureRedirect = true;
        for (const decl of cmd.graphqlOps) {
          const existing = p.graphqlOps.find((d) => d.name === decl.name);
          if (existing) Object.assign(existing, decl);
          else p.graphqlOps.push(decl);
        }
        saveProfiles(all, home);
        io.err(`profile "${cmd.name}" scope updated — the next connect will ask you to re-pair (scope diff)`);
        return EXIT.OK;
      }
      case 'profile-remove': {
        const all = loadProfiles(home);
        if (!all[cmd.name]) return runCliUnknownProfile(cmd.name, home);
        delete all[cmd.name];
        saveProfiles(all, home);
        rmSync(identityPath(cmd.name, deps.identityDir), { force: true });
        // …and the pin beside it, or a profile re-created under this name
        // inherits a browser identity it never paired with (#208).
        rmSync(extensionPinPath(cmd.name, deps.trustDir ?? deps.identityDir), { force: true });
        io.err(`profile "${cmd.name}" removed — also revoke fpx-${cmd.name} in the ContextMint Bridge extension popup`);
        return EXIT.OK;
      }
      case 'fetch':
        return await runFetch(withTimeout(cmd, deps.env), getProfile(cmd.profile, home), io, deps.makeServer);
      case 'read':
        return await runRead(cmd, getProfile(cmd.profile, home), io, deps.makeServer);
      case 'session':
        return await runSession(cmd, getProfile(cmd.profile, home), io, deps.bootstrapFn);
      case 'dom':
        return await runDom(cmd, getProfile(cmd.profile, home), io, deps.makeServer);
      case 'dom-list':
        return await runDomList(cmd, getProfile(cmd.profile, home), io, deps.makeServer);
      case 'capture':
        return await runCapture(cmd, getProfile(cmd.profile, home), io, deps.makeServer);
      case 'capture-redirect':
        return await runCaptureRedirect(cmd, getProfile(cmd.profile, home), io, deps.makeServer);
      case 'graphql':
        return await runGraphql(cmd, getProfile(cmd.profile, home), io, deps.makeServer);
      case 'write-cookies':
        return await runWriteCookies(cmd, getProfile(cmd.profile, home), io, deps.makeServer);
      case 'download':
        return await runDownload(withTimeout(cmd, deps.env), getProfile(cmd.profile, home), io, deps.makeServer);
      case 'health':
        return await runHealth(withTimeout(cmd, deps.env), getProfile(cmd.profile, home), io, deps.makeServer);
      case 'trust':
        return await runTrust(cmd, io, deps.trustDir ?? deps.identityDir);
      case 'pair':
        return await runPair(cmd, getProfile(cmd.profile, home), io, deps.makeServer);
    }
  } catch (err) {
    if (err instanceof UsageError) {
      io.err(`fpx: ${err.message}`);
      if (err.hint) io.err(`  hint: ${err.hint}`);
      return EXIT.USAGE;
    }
    io.err(`fpx: unexpected error: ${err instanceof Error ? err.message : String(err)}`);
    return EXIT.BRIDGE;
  }
}

function runCliUnknownProfile(name: string, home: string): never {
  getProfile(name, home); // always throws the canonical UsageError
  throw new Error('unreachable');
}
