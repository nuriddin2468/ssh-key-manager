// A lost device's SSH keys, off the servers and git services they open
// (see SECURITY.md): which can go, where, and what taking them off did.

import type { HostEntry } from '@/bindings/HostEntry';
import type { KeysTakenOff } from '@/bindings/KeysTakenOff';
import type { LostKey } from '@/bindings/LostKey';
import type { LostKeys } from '@/bindings/LostKeys';
import { gitService, isConcrete } from '@/features/hosts/model';
import { sameAccount, serverAccount } from '@/features/keys/rotation/plan';
import { shortFingerprint } from '@/lib/format';
import { type HostOutcome, outcomeOf } from './phoneKeys';

/** Another of the user's computers still signs in with it: it is replaced there first. */
export const isShared = (key: LostKey) => key.here || key.also.length > 0;

/**
 * Ticked at first: a key only the lost device had. One an agent held may be
 * on other computers, one another device's record tells may be its too, and a
 * security key's is no use without it.
 */
export const startTicked = (key: LostKey) =>
  !isShared(key) && !key.maybe.length && !key.agent && !key.hardware;

/**
 * What the user chose for a key: `null` when it was unticked; else the devices
 * the dialog said may have it, which the tick is the user's word on.
 */
export type Picked = readonly string[] | null;

export const pickOf = (key: LostKey, on: boolean): Picked =>
  on ? key.maybe.map((device) => device.key) : null;

/**
 * The keys to take off: those that can go and are ticked, by `picked` where
 * the user chose. A tick doesn't count for a device that came up after it.
 */
export function chosenKeys(
  keys: readonly LostKey[],
  picked: ReadonlyMap<string, Picked>,
): LostKey[] {
  return keys.filter((key) => {
    if (isShared(key)) return false;
    const pick = picked.get(key.fingerprint);
    if (pick === undefined) return startTicked(key);
    return pick !== null && key.maybe.every((device) => pick.includes(device.key));
  });
}

/** It has, or may have, keys nobody told: they can be found on a server. */
export const mayHaveOthers = (keys: LostKeys) => !keys.told || keys.more;

/**
 * The other names in the config of the account `alias` signs in to: one of
 * them may use the key that `alias` doesn't.
 */
export function otherNames(alias: string, hosts: readonly HostEntry[]): string[] {
  const named = hosts.filter((host) => isConcrete(host) && host.patterns[0]);
  const block = named.find((host) => host.patterns[0] === alias);
  if (!block) return [];
  const account = serverAccount(block);
  const names = named
    .filter((host) => sameAccount(account, serverAccount(host)))
    .map((host) => host.patterns[0] ?? '');
  return [...new Set(names)].filter((name) => name !== alias);
}

/** What taking `keys` off a host did, with whose key let this computer in. */
export function takenOff(result: KeysTakenOff, keys: readonly LostKey[]): HostOutcome {
  if (result.by === 'lostKey') {
    const fingerprint = result.key ?? '';
    const name = keys.find((key) => key.fingerprint === fingerprint)?.name;
    return { kind: 'lostKey', host: result.host, key: name ?? shortFingerprint(fingerprint) };
  }
  if (result.by === 'unknown') return { kind: 'unknownKey', host: result.host };
  if (result.left) return { kind: 'left' };
  return outcomeOf('remove', result.server);
}

/** A git service the user has, where only its website takes a key off. */
export interface GitSite {
  name: string;
  /** Its page of SSH keys, for the ones the app knows. */
  url: string | null;
}

/** Where the known services list the user's SSH keys, by the names `gitService` gives. */
const KEY_PAGES: Record<string, string> = {
  GitHub: 'https://github.com/settings/keys',
  GitLab: 'https://gitlab.com/-/user_settings/ssh_keys',
  Bitbucket: 'https://bitbucket.org/account/settings/ssh-keys/',
  Codeberg: 'https://codeberg.org/user/settings/keys',
};

/** The hosts the known services sign in at, to look for in `known_hosts`. */
export const GIT_HOSTS: readonly { host: string; service: string }[] = [
  { host: 'github.com', service: 'GitHub' },
  { host: 'gitlab.com', service: 'GitLab' },
  { host: 'bitbucket.org', service: 'Bitbucket' },
  { host: 'codeberg.org', service: 'Codeberg' },
  { host: 'ssh.dev.azure.com', service: 'Azure DevOps' },
];

/** The git services of the config, and `known`, the ones this computer has signed in to; once each. */
export function gitSites(hosts: readonly HostEntry[], known: readonly string[]): GitSite[] {
  const names = [...hosts.map(gitService), ...known].filter((name) => name !== null);
  return [...new Set(names)].map((name) => ({ name, url: KEY_PAGES[name] ?? null }));
}

/** A public key line, as pasted: options before the key are dropped, a comment is its name. */
export function parsePublicKey(text: string): { publicKey: string; name: string | null } | null {
  const found =
    /(?:^|\s)((?:ssh|ecdsa|sk-ssh|sk-ecdsa)-[\w.@-]+)\s+(AAAA[\w+/]+={0,2})(?:\s+(.*))?$/.exec(
      text.trim(),
    );
  if (!found) return null;
  return { publicKey: `${found[1]} ${found[2]}`, name: found[3]?.trim() || null };
}
