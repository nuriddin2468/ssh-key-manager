// What follows a server into its projects: the things it needs to connect.
// A server's key and its jump servers (theirs too) join the projects that
// hold the server; nothing goes the other way, so a key never pulls in the
// servers that use it. A server's saved password and a key's passphrase
// store no membership: they show wherever their server or key is.

import type { HostEdit } from '@/bindings/HostEdit';
import type { HostEntry } from '@/bindings/HostEntry';
import type { KeyView } from '@/bindings/KeyView';
import type { MemberChange } from '@/bindings/MemberChange';
import type { Project } from '@/bindings/Project';
import type { ProjectMember } from '@/bindings/ProjectMember';
import { blockOf, type KeyBlock } from '@/features/hosts/keyFor';
import { holds, memberKey } from './model';

/** How a server connects: the keys it offers and the jump servers it goes through. */
export interface Links {
  /** `IdentityFile` values, as written. */
  identityFiles: readonly string[];
  /** The `ProxyJump` value, as written; `null` or `none` for none. */
  proxyJump: string | null;
  /** The block they are read in, for `%n`-style tokens in `identityFiles`. */
  block?: KeyBlock;
}

/** The key an `IdentityFile` value names in a block (`keyForFile`). */
export type KeyFinder = (file: string, block?: KeyBlock) => KeyView | undefined;

/** Something a server needs, with the name the user knows it by. */
export interface Need {
  member: ProjectMember;
  /** A key's name, a jump server's alias. */
  name: string;
}

/**
 * How the block an edit writes connects: its `IdentityFile`s and
 * `ProxyJump`, read in `block` (its id once saved, and its names).
 */
export function editLinks(edit: HostEdit, block: KeyBlock = {}): Links {
  const values = (name: string) =>
    edit.options.filter((o) => o.key.toLowerCase() === name).map((o) => o.value);
  const names = edit.patterns.filter((p) => !p.startsWith('!'));
  return {
    identityFiles: values('identityfile'),
    proxyJump: values('proxyjump')[0] ?? null,
    block: {
      alias: edit.patterns.length === 1 && !/[*?]/.test(names[0] ?? '') ? names[0] : undefined,
      hostName: values('hostname')[0],
      user: values('user')[0],
      ...block,
    },
  };
}

/** The links of a block in `~/.ssh/config`. */
export function linksOf(host: HostEntry): Links {
  return { identityFiles: host.identityFiles, proxyJump: host.proxyJump, block: blockOf(host) };
}

/**
 * The hosts a `ProxyJump` value names, in order: `[user@]host[:port]` or
 * `ssh://[user@]host[:port]`, separated by commas. `none` names none.
 */
export function jumpHosts(proxyJump: string | null): string[] {
  const value = proxyJump?.trim() ?? '';
  if (value === '' || value.toLowerCase() === 'none') return [];
  return value
    .split(',')
    .map((hop) => {
      const plain = hop.trim().replace(/^ssh:\/\//i, '');
      const host = plain.slice(plain.lastIndexOf('@') + 1);
      if (host.startsWith('[')) return host.slice(1, host.indexOf(']'));
      return host.replace(/:\d+$/, '');
    })
    .filter(Boolean);
}

/**
 * The block a host name names: the first that lists it, not a wildcard, as
 * ssh reads them; names compared in any case, as ssh compares them. A block
 * that lists a wildcard too (`Host web *.corp`) holds for other servers as
 * well: what it needs isn't followed, as with `Host *`.
 */
export function hostBlock(hosts: readonly HostEntry[], alias: string): HostEntry | undefined {
  const wanted = alias.toLowerCase();
  return hosts.find(
    (h) => h.kind === 'host' && !h.isWildcard && h.patterns.some((p) => p.toLowerCase() === wanted),
  );
}

/** The name `block` lists for `alias`, as written there (a project holds it so). */
function listedAs(block: HostEntry, alias: string): string {
  return block.patterns.find((p) => p.toLowerCase() === alias.toLowerCase()) ?? alias;
}

/**
 * What a server with `links` needs to connect, as project members: the keys
 * it offers (those the key list knows, with a fingerprint) and the jump
 * servers it goes through that are hosts of `~/.ssh/config`, and what those
 * need, in turn. `self` (the server's own alias) is never one of them.
 *
 * Not followed: what `Host *` and `Match` blocks add (they hold for every
 * server, not this one), a jump made with `ProxyCommand` alone, jump servers
 * in files the config `Include`s, and the server's own `ProxyJump` when an
 * earlier `Host *` block sets one first (ssh takes the first value it reads).
 */
export function serverNeeds(
  links: Links,
  hosts: readonly HostEntry[],
  keyFor: KeyFinder,
  self?: string,
): Need[] {
  const needs: Need[] = [];
  // Host names compare in any case.
  const keyOf = (member: ProjectMember) =>
    memberKey(member.type === 'host' ? { ...member, alias: member.alias.toLowerCase() } : member);
  const seen = new Set<string>(self ? [keyOf({ type: 'host', alias: self })] : []);
  const add = (need: Need) => {
    const key = keyOf(need.member);
    if (seen.has(key)) return false;
    seen.add(key);
    needs.push(need);
    return true;
  };
  const visit = (current: Links) => {
    for (const file of current.identityFiles) {
      const key = keyFor(file, current.block);
      if (key?.fingerprint)
        add({ member: { type: 'key', fingerprint: key.fingerprint }, name: key.name });
    }
    for (const jump of jumpHosts(current.proxyJump)) {
      const block = hostBlock(hosts, jump);
      if (!block) continue;
      const alias = listedAs(block, jump);
      if (add({ member: { type: 'host', alias }, name: alias })) visit(linksOf(block));
    }
  };
  visit(links);
  return needs;
}

/** `after`'s needs that `before` didn't have: what a change of links brings in. */
export function newNeeds(before: readonly Need[], after: readonly Need[]): Need[] {
  const had = new Set(before.map((need) => memberKey(need.member)));
  return after.filter((need) => !had.has(memberKey(need.member)));
}

/** The changes that put `members` into each of `into` that doesn't hold them yet. */
export function joins(into: readonly Project[], members: readonly ProjectMember[]): MemberChange[] {
  return into.flatMap((project) =>
    members
      .filter((member) => !holds(project, member))
      .map((member) => ({ project: project.id, member, included: true })),
  );
}

/** The changes that turn `made` back. */
export function undoOf(made: readonly MemberChange[]): MemberChange[] {
  return [...made].reverse().map((change) => ({ ...change, included: !change.included }));
}

/** The projects that hold `member`. */
export function holding(projects: readonly Project[], member: ProjectMember): Project[] {
  return projects.filter((project) => holds(project, member));
}

/** The names a block's patterns give a host by: not wildcards or negations. */
function namesOf(patterns: readonly string[]): string[] {
  return patterns.filter((p) => p && !p.startsWith('!') && !/[*?]/.test(p));
}

/**
 * What a server's editor saving `edit` over `host` brings into the
 * server's projects: what it needs now that it didn't before, held by any
 * of its names before the save or after (a rename too). `null` when it
 * needs nothing new, or has no name to be held by.
 */
export function followAfterSave(
  host: HostEntry,
  edit: HostEdit,
  hosts: readonly HostEntry[],
  keyFor: KeyFinder,
): { servers: string[]; aliases: string[]; needs: Need[] } | null {
  const [server] = namesOf(edit.patterns);
  const [was] = namesOf(host.patterns);
  if (!server) return null;
  const before = serverNeeds(linksOf(host), hosts, keyFor, was);
  // The backend's expansion of the saved block holds while what `%n`, `%h`
  // and `%r` stand for stays; renamed or pointed elsewhere, it is expanded
  // again from the edit.
  const links = editLinks(edit);
  const old = blockOf(host);
  const same =
    links.block?.alias === old.alias &&
    links.block?.hostName === old.hostName &&
    links.block?.user === old.user;
  const after = serverNeeds(
    same ? { ...links, block: { ...links.block, hostId: host.id } } : links,
    hosts,
    keyFor,
    server,
  );
  const needs = newNeeds(before, after);
  if (needs.length === 0) return null;
  return {
    servers: [server],
    aliases: [...new Set([...namesOf(host.patterns), ...namesOf(edit.patterns)])],
    needs,
  };
}
