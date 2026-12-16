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
import { holds, memberKey } from './model';

/** How a server connects: the keys it offers and the jump servers it goes through. */
export interface Links {
  /** `IdentityFile` values, as written. */
  identityFiles: readonly string[];
  /** The `ProxyJump` value, as written; `null` or `none` for none. */
  proxyJump: string | null;
}

/** Something a server needs, with the name the user knows it by. */
export interface Need {
  member: ProjectMember;
  /** A key's name, a jump server's alias. */
  name: string;
}

/** How the block an edit writes connects: its `IdentityFile`s and `ProxyJump`. */
export function editLinks(edit: HostEdit): Links {
  const values = (name: string) =>
    edit.options.filter((o) => o.key.toLowerCase() === name).map((o) => o.value);
  return { identityFiles: values('identityfile'), proxyJump: values('proxyjump')[0] ?? null };
}

/** The links of a block in `~/.ssh/config`. */
export function linksOf(host: HostEntry): Links {
  return { identityFiles: host.identityFiles, proxyJump: host.proxyJump };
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

/** The block a project's host alias names: one that lists it, not a wildcard. */
export function hostBlock(hosts: readonly HostEntry[], alias: string): HostEntry | undefined {
  return hosts.find((h) => h.kind === 'host' && !h.isWildcard && h.patterns.includes(alias));
}

/**
 * What a server with `links` needs to connect, as project members: the keys
 * it offers (those the key list knows, with a fingerprint) and the jump
 * servers it goes through that are hosts of `~/.ssh/config`, and what those
 * need, in turn. `self` (the server's own alias) is never one of them.
 */
export function serverNeeds(
  links: Links,
  hosts: readonly HostEntry[],
  keyFor: (file: string) => KeyView | undefined,
  self?: string,
): Need[] {
  const needs: Need[] = [];
  const seen = new Set<string>(self ? [memberKey({ type: 'host', alias: self })] : []);
  const add = (need: Need) => {
    const key = memberKey(need.member);
    if (seen.has(key)) return false;
    seen.add(key);
    needs.push(need);
    return true;
  };
  const visit = (current: Links) => {
    for (const file of current.identityFiles) {
      const key = keyFor(file);
      if (key?.fingerprint)
        add({ member: { type: 'key', fingerprint: key.fingerprint }, name: key.name });
    }
    for (const alias of jumpHosts(current.proxyJump)) {
      const block = hostBlock(hosts, alias);
      if (!block) continue;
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
