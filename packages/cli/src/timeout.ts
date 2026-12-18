import { VERB_DEADLINE_GRACE_MS } from '@fetchproxy/server';
import { UsageError } from './output.js';

export const TIMEOUT_ENV = 'FPX_TIMEOUT_MS';

/**
 * The longest delay `setTimeout` holds, here and in the browser. One past it
 * and the timer fires after 1 ms, so an over-long wait would fail at once.
 */
export const MAX_TIMER_MS = 2 ** 31 - 1;

/** `MAX_TIMER_MS` less the reply grace the server adds to a per-call window. */
export const MAX_TIMEOUT_MS = MAX_TIMER_MS - VERB_DEADLINE_GRACE_MS;

/** How long a fetch verb may wait, and who said so (the error names it). */
export interface TimeoutSetting {
  /** `0` means no limit. */
  ms: number;
  from: '--timeout' | typeof TIMEOUT_ENV;
}

/** Plain decimals only: `Number()` reads `''` as 0, which here means "forever". */
function parseLimit(raw: string, msPerUnit: number, expects: string): number {
  if (!/^(\d+(\.\d*)?|\.\d+)$/.test(raw)) {
    throw new UsageError(`${expects} (0 = no limit), got ${JSON.stringify(raw)}`);
  }
  const ms = Number(raw) * msPerUnit;
  if (ms > MAX_TIMEOUT_MS) {
    throw new UsageError(
      `${expects}: ${raw} is too large (at most ${Math.floor(MAX_TIMEOUT_MS / msPerUnit)})`,
      'use 0 for no limit',
    );
  }
  // A tiny positive limit must not round down to 0, the opposite of a limit.
  return ms === 0 ? 0 : Math.max(1, Math.round(ms));
}

/** `--timeout`, in SECONDS like every other timeout the CLI takes. */
export function parseTimeoutFlag(raw: string | undefined): TimeoutSetting | undefined {
  if (raw === undefined) return undefined;
  return { ms: parseLimit(raw, 1000, '--timeout expects seconds'), from: '--timeout' };
}

/**
 * The flag if given, else `FPX_TIMEOUT_MS`, else `undefined`: the server keeps
 * its own default rather than this package carrying a copy of it.
 *
 * A malformed variable is a usage error, not a warning: carrying on with 30 s
 * would look exactly like the setting not working. Empty counts as unset, and
 * the variable is not read at all when the flag already answers.
 */
export function resolveTimeout(
  flag: TimeoutSetting | undefined,
  env: Record<string, string | undefined>,
): TimeoutSetting | undefined {
  if (flag !== undefined) return flag;
  const raw = env[TIMEOUT_ENV];
  if (raw === undefined || raw === '') return undefined;
  return { ms: parseLimit(raw, 1, `${TIMEOUT_ENV} expects milliseconds`), from: TIMEOUT_ENV };
}
