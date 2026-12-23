// A device's SSH key on this computer's servers: a phone's to put on them
// (docs/mobile.md, step J), a lost one's to take off. Which hosts to tick,
// and what changing one did.

import type { HostEntry } from '@/bindings/HostEntry';
import type { ServerKeys } from '@/bindings/ServerKeys';
import { explain } from '@/features/hosts/login';
import { gitService, isConcrete } from '@/features/hosts/model';

/**
 * Directives that run a program, which the phone never does: a host whose
 * block has one is a host the phone can't connect to (as `sshkm-ssh`'s
 * route decides, by the host's own block here).
 */
const PHONE_NEVER = new Set(['proxycommand', 'localcommand', 'knownhostscommand']);

/** One of this computer's hosts, to tick or not. */
export interface ServerChoice {
  alias: string;
  /** Its `ProxyJump`. */
  via: string | null;
  /** The directive, as written, that keeps the phone from connecting to it. */
  phoneCannot: string | null;
}

/**
 * The hosts of the config with a name of their own, once each, in file
 * order; not git services, which give no shell (their keys go on through
 * the service's website).
 */
export function serverChoices(hosts: readonly HostEntry[]): ServerChoice[] {
  const seen = new Set<string>();
  const choices: ServerChoice[] = [];
  for (const host of hosts) {
    const alias = host.patterns[0];
    if (!isConcrete(host) || !alias || seen.has(alias) || gitService(host)) continue;
    seen.add(alias);
    const runs = host.options.find(
      (option) =>
        PHONE_NEVER.has(option.key.toLowerCase()) && option.value.trim().toLowerCase() !== 'none',
    );
    choices.push({ alias, via: host.proxyJump, phoneCannot: runs?.key ?? null });
  }
  return choices;
}

/** The hosts ticked at first: the ones the phone can connect to. */
export const suggested = (choices: readonly ServerChoice[]) =>
  new Set(choices.filter((choice) => !choice.phoneCannot).map((choice) => choice.alias));

/** A key going onto a host, or coming off it. */
export type Change = 'add' | 'remove';

/** What changing a host did. */
export type HostOutcome =
  | { kind: 'running' }
  /** The key is in `authorized_keys` now, or was already. */
  | { kind: 'added' }
  | { kind: 'present' }
  /** Lines with the key went, or there were none. */
  | { kind: 'removed' }
  | { kind: 'absent' }
  /** Taking a key off: this computer doesn't get in by a key of its own, so nothing changed. */
  | { kind: 'notOwnKey' }
  /** Signing in failed otherwise. */
  | { kind: 'login'; run: ServerKeys }
  /** Signed in, but the server's shell couldn't change `authorized_keys`. */
  | { kind: 'server'; output: string }
  /** The phone's record has another key than the one shown: nothing changed. */
  | { kind: 'keyChanged' }
  /** Taking keys off: this computer signs in to `host`, the same account, with one of them, named `key`. */
  | { kind: 'lostKey'; host: string; key: string }
  /** `ssh` didn't say which key let this computer in to `host`. */
  | { kind: 'unknownKey'; host: string }
  /** Taking keys off: one is still in the file read back after it. */
  | { kind: 'left' }
  /** Another of the user's devices turned out to have the key, or may have it. */
  | { kind: 'shared' }
  /** The command failed outright. */
  | { kind: 'error'; message: string };

export function outcomeOf(change: Change, result: ServerKeys): HostOutcome {
  if (!result.read) {
    // Only this computer's keys were offered: turned down, it has none there.
    if (change === 'remove' && explain(result).kind === 'keysRejected') {
      return { kind: 'notOwnKey' };
    }
    return { kind: 'login', run: result };
  }
  if (!result.ok) return { kind: 'server', output: result.output };
  if (change === 'add') return { kind: result.changed ? 'added' : 'present' };
  return { kind: result.changed ? 'removed' : 'absent' };
}

/** The hosts of a run that are still to be done. */
export const failedHosts = (outcomes: Readonly<Record<string, HostOutcome>> | null) =>
  Object.entries(outcomes ?? {})
    .filter(([, outcome]) => outcome.kind !== 'running' && !settled(outcome))
    .map(([alias]) => alias);

/** The outcomes that leave nothing to do on the host. */
export const settled = (outcome: HostOutcome | undefined) =>
  outcome?.kind === 'added' ||
  outcome?.kind === 'present' ||
  outcome?.kind === 'removed' ||
  outcome?.kind === 'absent';
